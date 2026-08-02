# **rev/Exposition**

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/idekCTF/2025/rev/Exposition

### **Challenge**

React Native 기반 APK가 주어졌고, 압축을 풀면 아래와 같다. 

```text
app-release.apk
├── classes.dex
├── classes2.dex
├── assets
│   └── index.android.bundle
├── lib
│   ├── arm64-v8a
│   │   ├── libhermes.so
│   │   └── libreactnative.so
│   └── ...
└── ...
```

DEX에는 검증 로직이 없고, 실제 코드는 `assets/index.android.bundle`에 Hermes 바이트코드로 들어 있다.

```text
magic             c61fbc03c103191f
bytecode version  96
functionCount     5409
stringCount       5964
```

처음에는 `hbctool`과 `hermes-dec`로 번들을 복원하려 했지만, Hermes bytecode 버전이 가장 최신 버전인 96이었다.

Hermes bytecode는 버전에 따라 헤더 구조와 opcode 번호가 달라진다. 기본 hbctool은 v96 번들을 읽지 못했고, 당시 hermes-dec의 hbc-decompiler도 v96에서 KeyError가 발생했다. 단순히 헤더의 버전만 지원되는 값으로 바꾸면 명령어가 잘못 해석되므로 해결되지 않는다.

다만 이 문제에서는 완전한 소스코드 복원이 필요하지 않았기 때문에, decompile 대신에 hbc-disassembler로 HASM 을 생성한 뒤 함수 및 문자열 테이블에서 `checkFlag`, `_checkFlag`를 검색해서 분석했다. 

디스어셈블하면 대부분은 React Native 런타임이고, 검증에 필요한 함수는 마지막 부분에 모여 있다.

```text
#5359  App
#5360  checkFlag
#5361  _checkFlag
#5363  ?anon_0_    실제 검증 로직
#5364  enc         RC4
#5369  (anonymous) Lights Out 검증
```

입력은 다음 형식을 만족해야 한다.

```text
idek{<61-byte payload>}
```

payload의 17번째와 34번째 문자는 `_`로 고정되어 있어 세 구역으로 나뉜다.

```text
A = payload[0:16]
B = payload[17:33]
C = payload[34:61]
```

세 구역의 검증 결과가 모두 참이면 통과한다.

#### **Region A**

구역 A는 날짜 문자열의 SHA-256과 하드코딩된 32바이트 배열을 XOR해 검증한다.

```text
K = [207,143,244,109,98,219,179,20,
     93,64,118,3,154,106,77,248,
     135,143,226,26,102,102,88,231,
     123,239,122,77,46,235,13,227]
```

앱은 `2025-00-00`을 날짜로 변환한다. Hermes에서는 이 값이 다음 날짜로 정규화된다.

```text
2024-11-30T00:00:00.000Z
```

따라서 검증값은 다음과 같다.

$$
\mathrm{wanted}=
\mathrm{SHA256}(\texttt{2024-11-30T00:00:00.000Z})
\oplus K
$$

결과는 각 바이트가 두 번씩 반복되며, 중복을 제거한 뒤 뒤집으면 A가 된다.

```python
import hashlib

DATE = b"2024-11-30T00:00:00.000Z"

K = bytes([
    207,143,244,109,98,219,179,20,
    93,64,118,3,154,106,77,248,
    135,143,226,26,102,102,88,231,
    123,239,122,77,46,235,13,227,
])

wanted = bytes(
    a ^ b
    for a, b in zip(hashlib.sha256(DATE).digest(), K)
)

assert all(wanted[i] == wanted[i + 1] for i in range(0, 32, 2))

print(wanted[::2][::-1].decode())
```

```text
d3spit3_th3_nam3
```

#### **Region B**

구역 B는 두 개의 8×8 Lights Out 퍼즐이다. 하드코딩된 좌표로 초기 상태를 만들고, 입력 16바트를 두 판의 조작?값으로 해석한다.

한 칸을 선택하면 해당 칸과 상하좌우가 함께 반전되므로, 각 칸의 상태 변화를 GF(2) 위의 선형방정식으로 표현할 수 있다. 두 보드의 해를 각각 8바이트로 인코딩한 뒤 이어 붙이면 구역 B 값이 완성된다.

```python
R3 = [(2,2),(4,0),(2,5),(0,0),(5,2),(6,0),(3,4),(3,0),(5,5),(0,6),(4,7),(5,6),(1,0),(5,0),(6,2),(3,6),(0,4),(7,0),(5,3),(2,0),(1,6),(6,7),(6,4),(7,7),(5,7),(1,7),(1,3),(1,5),(7,2),(3,1),(2,1),(5,4),(0,3)]
R14 = [(7,4),(2,6),(2,3),(1,3),(6,0),(4,0),(3,1),(5,4),(7,2),(6,6),(4,4),(7,1),(1,7),(0,6),(4,7),(7,6),(1,5),(3,2),(0,0),(3,0),(1,0),(4,2),(3,4),(5,5),(0,1),(7,7),(0,7),(2,0),(7,0),(1,6),(4,3),(4,1),(5,0),(7,3),(5,3),(6,4)]

def solve(coords):
    A = matrix(GF(2), [[((i//8-j//8)**2 + (i%8-j%8)**2 <= 1) for j in range(64)] for i in range(64)])
    b = vector(GF(2), [(i//8, i%8) in coords for i in range(64)])
    try:
        x = A.solve_right(b)
    except:
        x = A.right_kernel_matrix()[0]
        if A*x != b:
            x = A.left_kernel().basis()[0] if A.left_kernel().dimension() > 0 else vector(GF(2), [0]*64)
    
    return bytes(sum(int(x[i*8+j]) << (7-j) for j in range(8)) or 95 for i in range(8))

print(solve(R3) + solve(R14))
```

```
No_Expo_was_Used
```

#### **Region C**

`#5364 enc`는 표준 RC4 구현이다.

```javascript
function enc(plaintext, key) {
    var S = Array.from({length: 256}, (_, i) => i);

    for (var i = 0, j = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key.length]) % 256;
        [S[i], S[j]] = [S[j], S[i]];
    }

    var out = [];
    for (var ch of plaintext) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        [S[i], S[j]] = [S[j], S[i]];
        out.push(ch.charCodeAt(0) ^ S[(S[i] + S[j]) % 256]);
    }

    return new Uint8Array(out);
}
```

암호문은 다음 27바이트다.

```text
T = [134,145,231,193,40,196,78,177,206,34,
     168,148,66,43,66,136,194,158,195,255,
     243,123,190,218,173,28,3]
```

키는 문자열 상수가 아니라 물리 엔진의 기본값을 이어 붙여 만든다.

```javascript
gravity = 0.15
airResistance = 0.996
bounceDamping = 0.7
collisionDamping = 0.8
zeroClampThreshold = 0.005
```

따라서 RC4 키는 다음과 같다.

```text
0.150.9960.70.80.005
```

이 키로 `T`를 복호화하면 C가 나온다.

```python
T = bytes([
    134,145,231,193,40,196,78,177,206,
    34,168,148,66,43,66,136,194,158,
    195,255,243,123,190,218,173,28,3,
])

KEY = b"0.150.9960.70.80.005"

def rc4(data, key):
    S = list(range(256))

    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]

    out = bytearray()
    i = j = 0

    for c in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xff])

    print(bytes(out).decode())

rc4(T, KEY)
```

```
in_the_cr34t10n_of_7hi5_4pp
```

### **Reference**

- https://github.com/P1sec/hermes-dec
- https://ok97465.github.io/2019/04/190421_LightsOutPuzzle
- https://p1sec.github.io/hermes-dec/opcodes_table.html