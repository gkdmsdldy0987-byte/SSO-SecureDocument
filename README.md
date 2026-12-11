# SSO-SecureDocument

Keycloak을 이용한 SSO 통합 인증 및 ECDSA 전자문서 서명·검증 서비스

## 프로젝트 소개

수업에서 제공된 SSO 예제를 기반으로 전자문서 서명 및
검증 서비스를 구현하였다.

서비스 A에서 전자서명을 생성하고, 서비스 B에서
전자서명을 검증하여 문서의 위변조 여부를 확인할 수 있다.

## 주요 기능

### Service A - SecureSign

- Google 계정 로그인
- 문서 업로드
- ECDSA 전자서명 생성 및 다운로드

### Service B - SecureVerify

- SSO를 통한 로그인
- 공개키를 이용한 전자서명 검증
- 문서 위변조 여부 및 해시값 출력

## 사용 기술

- Node.js, Express, EJS
- Docker, Keycloak
- Google OAuth 2.0, OpenID Connect
- ECDSA (P-256), SHA-256

## 실행 방법

Keycloak 실행

```bash
docker compose up -d
```

키 생성 및 공개키 복사

```bash
cd dweb-client-1
node generateKeys.js
cp public.pem ../dweb-client-2/public.pem
```

각 서비스 폴더에서 실행

```bash
npm install
node app.js
```

실행 전 Keycloak Realm, Client, Google Identity Provider
및 각 서비스의 .env 파일 설정이 필요하다.

- Service A: http://localhost:9000
- Service B: http://localhost:9001

## 테스트 결과

- SSO 통합 로그인 성공
- 원본 문서 전자서명 검증 성공
- 위변조 문서 전자서명 검증 실패 확인

---

<p align="left"><img src="./images/INU.png" width="40%"></p>

#### Dweb ❌ Incheon National University (INU)

## 🌟 Cryptography and Web Authentication

본 프로젝트는 수업에서 제공된 예제 코드를 기반으로 구현하였다.

⚠️ Copyright © 2025. _Dweb_ All Rights Reserved.

<p align="right"><img src="./images/Dweb.png" width="40%"></p>
