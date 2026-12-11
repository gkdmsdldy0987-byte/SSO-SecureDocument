require("dotenv").config();

const express = require("express");
const session = require("express-session");
const passport = require("passport");
const { Issuer, Strategy } = require("openid-client");
const path = require("path");
const crypto = require("crypto");
const fs = require("fs");
const multer = require("multer");

const {
  PORT = 9001,
  SESSION_SECRET,
  KEYCLOAK_ISSUER, // http://localhost:8080/realms/SSO-Demo
  KEYCLOAK_CLIENT_ID,
  KEYCLOAK_CLIENT_SECRET,
  KEYCLOAK_CALLBACK_URL, // http://localhost:9001/callback
} = process.env;

const app = express();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024,
  },
});

const publicKey = fs.readFileSync( //공개 키 불러오기
  path.join(__dirname, "public.pem")
);

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.static(path.join(__dirname, "public")));

app.use(
  session({
    name: "mallB.sid", // Mall B cookie name
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
    },
  })
);

app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));

function ensureAuthenticated(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated()) return next();
  res.redirect("/login");
}

async function setupAuth() {
  const issuer = await Issuer.discover(KEYCLOAK_ISSUER);
  console.log("[Mall B] Discovered issuer:", issuer.issuer);
  console.log("[Mall B] end_session_endpoint:", issuer.metadata.end_session_endpoint);

  const client = new issuer.Client({
    client_id: KEYCLOAK_CLIENT_ID,
    client_secret: KEYCLOAK_CLIENT_SECRET,
    redirect_uris: [KEYCLOAK_CALLBACK_URL],
    response_types: ["code"],
  });

  const strategy = new Strategy(
    {
      client,
      params: {
        scope: "openid profile email",
        kc_idp_hint: "google",
      },
    },
    (tokenset, userinfo, done) => {
      const user = {
        id: userinfo.sub,
        name: userinfo.name,
        email: userinfo.email,
        picture: userinfo.picture,
        tokens: {
          id_token: tokenset.id_token,
        },
        loginAt: new Date().toISOString(),
      };
      console.log("[Mall B] Logged in:", user.email);
      return done(null, user);
    }
  );

  passport.use("keycloak", strategy);

  app.get("/", (req, res) => {
    res.render("index", { user: req.user });
  });

  // ECDSA 전자서명 검증
  app.post(
    "/verify",
    ensureAuthenticated,
    upload.fields([
      { name: "document", maxCount: 1 },
      { name: "signature", maxCount: 1 },
    ]),
    (req, res) => {

      // 업로드된 파일 확인
      if (!req.files?.document || !req.files?.signature) {
        return res.status(400).send(
          "문서와 전자서명 파일을 모두 업로드해 주세요."
        );
      }

      // 문서 및 전자서명 데이터
      const document = req.files.document[0].buffer;
      const signature = req.files.signature[0].buffer;

      // SHA-256 해시값 계산
      const hash = crypto.createHash("sha256")
        .update(document)
        .digest("hex");

      // ECDSA 전자서명 검증
      const isValid = crypto.verify(
        "sha256",
        document,
        publicKey,
        signature
      );

      // 터미널에 결과 출력
      console.log("Document:", req.files.document[0].originalname);
      console.log("SHA-256:", hash);
      console.log("Verification Result:", isValid);

      // 웹페이지에 검증 결과 전달
      res.render("verify", {
        user: req.user,
        result: isValid,
        hash: hash,
      });
    }
  );

  app.get("/login", passport.authenticate("keycloak"));

  app.get(
    "/callback",
    passport.authenticate("keycloak", {
      failureRedirect: "/",
      successRedirect: "/verify",
    })
  );

  app.get("/verify", ensureAuthenticated, (req, res) => {
    res.render("verify", { 
      user: req.user,
      result: null,
      hash: null,
    });
  });

  app.get("/profile", ensureAuthenticated, (req, res) => {
    res.render("profile", { user: req.user });
  });

  app.get("/logout", ensureAuthenticated, (req, res) => {
    const idToken = req.user?.tokens?.id_token;
    const endSessionUrl = issuer.metadata.end_session_endpoint; // ✅ 여기!

    req.logout(() => {
      req.session.destroy(() => {
        res.clearCookie("mallB.sid", {
          path: "/",
          httpOnly: true,
          sameSite: "lax",
          // secure: true,   // https only
        });

        if (!endSessionUrl) {
          console.error("[Mall B] end_session_endpoint not found");
          return res.redirect("/");
        }

        const redirect = encodeURIComponent(`http://localhost:${PORT}/`);
        let url =
          `${endSessionUrl}?post_logout_redirect_uri=${redirect}` +
          `&client_id=${KEYCLOAK_CLIENT_ID}`;
        if (idToken) url += `&id_token_hint=${idToken}`;

        console.log("[Mall B] logout redirect =>", url);
        return res.redirect(url);
      });
    });
  });

  app.listen(PORT, () => {
    console.log(`Mall B listening on http://localhost:${PORT}`);
  });
}

setupAuth().catch((err) => {
  console.error("Failed to setup auth (Mall B):", err);
  process.exit(1);
});
