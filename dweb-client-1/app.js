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
  PORT,
  SESSION_SECRET,
  KEYCLOAK_ISSUER,
  KEYCLOAK_CLIENT_ID,
  KEYCLOAK_CLIENT_SECRET,
  KEYCLOAK_CALLBACK_URL,
} = process.env;

const app = express();
const upload = multer({
  storage: multer.memoryStorage(), //upload된 파일을 메모리에 저장
  limits: { //파일 업로드 제한
    fileSize: 10*1024*1024,
  },
});
const privateKey = fs.readFileSync( //개인키 불러오기
  path.join(__dirname, "private.pem")
);

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.static(path.join(__dirname, "public")));

// Session
app.use(
  session({
    name: "mallA.sid", // Cookie name for Mall A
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
  if (req.isAuthenticated && req.isAuthenticated()) next();
  else res.redirect("/login");
}

async function setupAuth() {
  const issuer = await Issuer.discover(KEYCLOAK_ISSUER);
  console.log("[Mall A] Issuer:", issuer.issuer);

  const client = new issuer.Client({
    client_id: KEYCLOAK_CLIENT_ID,
    client_secret: KEYCLOAK_CLIENT_SECRET,
    redirect_uris: [KEYCLOAK_CALLBACK_URL],
    response_types: ["code"],
  });

  passport.use(
    "keycloak",
    new Strategy(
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
        };
        return done(null, user);
      }
    )
  );

  // ⭐ 홈
  app.get("/", (req, res) => {
    res.render("index", { user: req.user });
  });

  // ⭐ 로그인 시작
  app.get("/login", passport.authenticate("keycloak"));

  // Callback
  app.get(
    "/callback",
    passport.authenticate("keycloak", {
      failureRedirect: "/",
      successRedirect: "/sign",
    })
  );

  app.get("/sign", ensureAuthenticated, (req, res) => {
    res.render("sign", { user: req.user });
  });

  // ECDSA 전자서명 생성
  app.post("/sign", ensureAuthenticated, upload.single("document"), (req, res) => {

    // 업로드된 파일이 없는 경우
    if (!req.file) {
      return res.status(400).send("문서를 업로드해 주세요.");
    }

    // 업로드된 문서 데이터
    const document = req.file.buffer;
    
    // SHA-256 해시값 계산
    const hash = crypto.createHash("sha256")
    .update(document)
    .digest("hex");
    
    // ECDSA 전자서명 생성
    const signature = crypto.sign(
      "sha256",
      document,
      privateKey
    );

    // 터미널에 결과 출력
    console.log("Document:", req.file.originalname);
    console.log("SHA-256:", hash);
    console.log("ECDSA Signature Generated!");

    // 전자서명 파일 다운로드
    res.setHeader("Content-Type", "application/octet-stream");    res.setHeader("Content-Disposition", 'attachment; filename="signature.sig"');
    res.send(signature);
  });
  
  app.get("/profile", ensureAuthenticated, (req, res) => {
    res.render("profile", { user: req.user });
  });

  app.get("/logout", ensureAuthenticated, (req, res) => {
    const idToken = req.user?.tokens?.id_token;
    const endSessionUrl = issuer.metadata.end_session_endpoint; // ✅ 여기!

    req.logout(() => {
      req.session.destroy(() => {
        // mallA Session cookie 삭제
        res.clearCookie("mallA.sid", {
          path: "/",
          httpOnly: true,
          sameSite: "lax",
        });

        if (!endSessionUrl) {
          console.error("[Mall A] end_session_endpoint not found");
          return res.redirect("/");
        }

        const redirect = encodeURIComponent(`http://localhost:${PORT}/`);
        let url =
          `${endSessionUrl}?post_logout_redirect_uri=${redirect}` +
          `&client_id=${KEYCLOAK_CLIENT_ID}`;

        if (idToken) {
          url += `&id_token_hint=${idToken}`;
        }

        console.log("[Mall A] logout redirect =>", url);

        return res.redirect(url); // Keycloak logout endpoint로 리다이렉트
      });
    });
  });

  app.listen(PORT, () => console.log(`Mall A http://localhost:${PORT}`));
}

setupAuth().catch((err) => console.error("Auth error:", err));
