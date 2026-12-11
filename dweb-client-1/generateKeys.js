//모듈 불러오기
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

// ECC 기반 개인키와 공개키 생성
const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
  publicKeyEncoding: {
    type: "spki",
    format: "pem",
  },
  privateKeyEncoding: {
    type: "pkcs8",
    format: "pem",
  },
});

const privatePath = path.join(__dirname, "private.pem");
const publicPath = path.join(__dirname, "public.pem");

// 기존 키 덮어쓰기 방지
if (fs.existsSync(privatePath) || fs.existsSync(publicPath)) { //해당 경로에 파일이 존재한다면
  console.log("이미 키가 존재합니다.");
  process.exit(1);
}

// 개인키 및 공개키 저장
fs.writeFileSync(privatePath, privateKey);
fs.writeFileSync(publicPath, publicKey);

console.log("ECDSA Key Pair Generated!");
console.log("Curve: P-256");
console.log("Private Key: private.pem");
console.log("Public Key: public.pem");