# KoTH/attested fun

### Challenge

각 팀에 Pixel 6 실기기가 주어지고, 라운드마다 바뀌는 challenge에 대해 세 Android 앱에서 attestation 결과 생성해 제출하는 KoTH 문제이다. 

```text
                         HMAC-SHA256(secret, round_id)
                                      │
                                      ▼
                            32-byte round challenge
                                      │
              ┌───────────────────────┼────────────────────────┐
              ▼                       ▼                        ▼
      biometricFun.apk          confFun.apk          IntegrityCheckJava.apk
       RSA/StrongBox             EC/StrongBox            Play Integrity
       BiometricPrompt       Protected Confirmation       Google backend
              │                       │                        │
      cert chain + sig       cert chain + CBOR + sig       integrity token
              └───────────────────────┼────────────────────────┘
                                      ▼
                         submissions/<team_id>.in
                                      │
                                      ▼
                              attestedfun verifier
                                      │
                                      ▼
                            results/<team_id>.out
```

라운드 challenge는 다음과 같다.

```python
challenge = HMAC_SHA256(secret, str(round_id))
```

### Analysis

`attestedfun`은 심볼이 strip된 x86-64 Rust 바이너리이다.

```text
$ file attestedfun
ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped

$ nm -C attestedfun
nm: attestedfun: no symbols
```

실행 시에 에러 문자열도 `mm!()` 매크로로 AES-128-CBC 암호화되어 다음처럼 출력된다.

```text
[[[abc3ffab52f1609e6e0d38fd374d35eb610abcc18bd89b16fca2166ba086cbe4 109]]]
```

```text
key = 1fenudafnH23ujj#
iv  = 889asdNN23ujjXXD
```

위 로그를 복호화하면 `Failed to read file`이다. 함수명과 평문 로그가 없으므로 힌트가 될 성공 task 문자열 등을 기준으로 검증 경로를 나눠서 분석해야한다. 

제출 파일에는 Base64 문자열이 정확히 12개 들어간다.

```text
0   bioCert1        Google Attestation root
1   bioCert2        intermediate
2   bioCert3        StrongBox L2
3   bioCert4        leaf attestation certificate
4   bioSignature    RSA-PSS(challenge)

5   confCert1       Google Attestation root
6   confCert2       intermediate
7   confCert3       StrongBox L2
8   confCert4       leaf attestation certificate
9   confSignature   ECDSA(confCBOR)
10  confCBOR        Protected Confirmation result

11  integrityToken  Base64(token XOR 0xE1)
```

입력 처리 로직을 분석해보면 `submissions/<team_id>.in`의 빈 줄을 제외한 각 줄을 Base64 decode한 뒤 항목 수가 12개인지 검사한다. 

```python
# pseudo code 
values = [
    base64_decode(line.strip())
    for line in open(f"submissions/{team_id}.in")
    if line.strip()
]
assert len(values) == 12
```

#### Biometric

Biometric 앱은 다음 정책으로 StrongBox RSA 키를 만든다.

```java
setAttestationChallenge(challenge);
setIsStrongBoxBacked(true);
setUserAuthenticationRequired(true);
setUserAuthenticationParameters(15, AUTH_BIOMETRIC_STRONG);
setUnlockedDeviceRequired(true);
setSignaturePaddings(SIGNATURE_PADDING_RSA_PSS);
```

서버는 인증서 chain과 RSA-PSS 서명 외에 leaf의 Android Key Attestation extension을 확인한다.

```text
attestationSecurityLevel == StrongBox(2)
keymasterSecurityLevel   == StrongBox(2)
userAuthType             == HW_AUTH_FINGERPRINT(2)
authTimeout              ∈ [5, 20]       # 앱에서는 15
osVersion                == 150000
osPatchLevel             == 202411
attestationChallenge     == round challenge

rootOfTrust.deviceLocked      == true
rootOfTrust.verifiedBootState == Verified(0)
rootOfTrust.verifiedBootKey   == allowlisted key
rootOfTrust.verifiedBootHash  == allowlisted hash
```

`authTimeout`은 실제 시간을 재는 서버 타이머가 아니고 키 생성 정책으로 인증서에 기록되는 값이다.

#### Protected Confirmation

Protected Confirmation 앱은 StrongBox EC 키에 다음 정책을 설정한다.

```java
setAttestationChallenge(challenge);
setIsStrongBoxBacked(true);
setUserAuthenticationRequired(true);
setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG);
setUserConfirmationRequired(true);
setUnlockedDeviceRequired(true);
```

서버는 Biometric과 같은 chain, StrongBox, OS, Verified Boot 조건과 다음 authorization tag를 확인한다.

```text
userAuthType                == HW_AUTH_FINGERPRINT(2)
trustedConfirmationRequired == present    # tag 508
unlockedDeviceRequired      == present    # tag 509
attestationChallenge        == round challenge
```

Android Protected Confirmation이 반환하는 CBOR도 정확히 다음 형태여야 한다.

```text
{
    "extra":  h'<challenge hex의 ASCII bytes>',
    "prompt": "<challenge hex string>"
}
```

`confSignature`은 이 CBOR 전체에 대한 ECDSA 서명이다.

#### Play Integrity

Play Integrity token은 Google의 공식 endpoint에서 해석한다.

```text
POST https://playintegrity.googleapis.com/v1/com.pizza.integritycheckjava:decodeIntegrityToken
```

검증기가 실제로 비교하는 JSON field는 다음과 같다.

```json
requestDetails.requestPackageName
    == "com.pizza.integritycheckjava"

requestDetails.requestHash
    == hex(round challenge)

appIntegrity.packageName
    == "com.pizza.integritycheckjava"

appIntegrity.certificateSha256Digest[0]
    == "4qklVGyquQ26FnzLLIaNW8-ziSiZbuyL2hXk0spKNyg"

appIntegrity.versionCode
    == "5"

deviceIntegrity.deviceRecognitionVerdict
    == ["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"]
```

`appRecognitionVerdict`, timestamp, account licensing, Play Protect는 검사하지 않는다.

Integrity 앱은 입력값을 그대로 `requestHash`로 사용하지 않고 다음 key로 XOR한다.

```java
byte[] key = {
    (byte) 0x42, (byte) 0xCA,
    (byte) 0x7E, (byte) 0x13
};

requestHash = hex(input XOR repeating(key));
```

따라서 앱에 넣을 값은 다음과 같다.

```python
key = bytes.fromhex("42ca7e13")
integrity_input = bytes(
    byte ^ key[index % 4]
    for index, byte in enumerate(challenge)
)
```

앱에서 다시 XOR하면 `requestHash == challenge`가 된다.

### Solve

Biometric과 Confirmation 앱은 challenge를 Intent extra로 전달해 실행한다.

```bash
adb shell am start \
  -n antonio.pizza.biometricfun/.MainActivity \
  --es extra_data "$CHALLENGE"

adb shell am start \
  -n antonio.pizza.conffun/.MainActivity \
  --es extra_data "$CHALLENGE"
```

지문 인증과 confirmation을 완료한 뒤 앱 데이터 디렉터리의 결과를 가져온다.

```bash
adb exec-out run-as antonio.pizza.biometricfun \
  cat files/bioSignature > pulled/bioSignature

adb exec-out run-as antonio.pizza.conffun \
  cat files/confCBOR > pulled/confCBOR
```

인증서 파일은 앱이 이미 Base64로 저장한다. Signature와 CBOR은 raw bytes이므로 제출할 때 Base64로 인코딩한다.

```python
from base64 import b64encode
from pathlib import Path


def read(name):
    return Path("pulled", name).read_bytes()


lines = [
    read("bioCert1"),
    read("bioCert2"),
    read("bioCert3"),
    read("bioCert4"),
    b64encode(read("bioSignature")),
    read("confCert1"),
    read("confCert2"),
    read("confCert3"),
    read("confCert4"),
    b64encode(read("confSignature")),
    b64encode(read("confCBOR")),
]

token = Path("integrity_token.txt").read_bytes().strip()
lines.append(b64encode(bytes(byte ^ 0xE1 for byte in token)))

TEAM_ID = 1
Path(f"submissions/{TEAM_ID}.in").write_bytes(b"\n".join(lines) + b"\n")
```

### SARA

여담이지만 출제자 Antonio Bianchi는 USENIX Security 2022 논문 [`SARA: Secure Android Remote Authorization`](https://www.usenix.org/system/files/sec22fall_imran.pdf)의 공저자였다.

논문의 위협 모델에서는 공격자가 Android normal OS의 root 권한을 얻어 앱의 입출력과 실행 흐름을 모두 제어할 수 있다고 가정한다. 반면 TEE와 원격 서버는 침해되지 않았다고 가정하며, 두 구성요소를 TCB로 둔다(§2.4)

![](images/DEFCON_CTF_Finals_2025_1.png)

논문은 원격 authorization에 필요한 조건을 `User Authentication`, `User Confirmation`, `Device Attestation`으로 나누고, 이를 세 TEE-backed API에 대응시킨다.

```text
User Authentication  ← BiometricPrompt
User Confirmation    ← Protected Confirmation
Device Attestation   ← Key Attestation
```

각 API의 역할은 논문 §2.3에 정리되어 있다.

```text
Key Attestation
    서버 challenge를 attestation certificate에 포함한다.
    서버는 certificate chain과 extension을 검사하여 키의 생성 위치와
    authorization policy를 확인한다.

BiometricPrompt
    등록된 생체 정보로 인증한 뒤에만 TEE 내부 키의 서명 연산을 허용한다.
    서버는 해당 공개키로 서명을 검증하여 사용자 인증 결과를 확인한다.

Protected Confirmation
    TEE의 trusted UI에 prompt를 표시하고 hardware button으로 확인받는다.
    confirmation key는 이때 표시된 prompt만 서명할 수 있으므로,
    서버는 사용자가 확인한 정확한 내용을 검증한다.
```

BiometricPrompt만 사용하면 사용자가 본 문구와 실제 서명 대상이 다를 수 있고, Protected Confirmation만 사용하면 버튼을 누른 사람이 등록된 사용자인지 알 수 없다. SARA는 이를 막기 위해 서버가 생성한 `prompt + nonce`를 두 키로 연쇄 서명한다(§4.3)

```text
s_bio  = Sign(biometricKey,    prompt || nonce)
s_conf = Sign(confirmationKey, prompt || nonce || s_bio)
```

`nonce`는 replay를 막고, 두 번째 서명에 `s_bio`를 포함하는 구조는 생체 인증과 사용자 확인을 같은 요청에 결합한다. 키 생성에 사용하는 `attestation challenge`와 매 authorization에 사용하는 이 `nonce`는 논문에서 서로 다른 값이다.

`attested_fun`은 이 연쇄 서명 대신 하나의 `round challenge`를 다음 네 결과에 공통으로 넣는다.

```text
round challenge
    ├─ 두 leaf certificate의 attestationChallenge
    ├─ Biometric RSA-PSS의 서명 대상
    ├─ Protected Confirmation CBOR의 prompt와 extra
    └─ Play Integrity requestHash
```

검증기는 4개의 결과에 같은 현재 라운드 값을 요구하므로, 이전 라운드의 인증서, 서명, token을 재사용할 수 없다.

이 문제는 SARA의 원 프로토콜을 재현한 건 아니지만, TEE가 만든 사용자 인증, 사용자 확인, 키 attestation 결과를 원격 서버가 검증하는 구조를 가져오고 여기에 Play Integrity를 이용한 앱과 기기 무결성 검증을 추가한 형태로 보였다. 

### Reference

- https://github.com/Nautilus-Institute/finals-2025/tree/main/attestedfun
- https://developer.android.com/privacy-and-security/security-key-attestation
- https://source.android.com/docs/security/features/keystore/attestation
- https://developer.android.com/privacy-and-security/security-android-protected-confirmation
- https://developer.android.com/google/play/integrity/verdicts
- https://www.usenix.org/conference/usenixsecurity22/presentation/imran

### ʕ ´•̥ ᴥ•̥`ʔ

![](images/DEFCON_CTF_Finals_2025_2.jpeg)

라이트업은 아니고 소재가 너무 흥미로운 문제라 메모해봤다... 


