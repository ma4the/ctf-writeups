# crypto/Cognitive Reminder

### Challenge

`server.py`에는 CRC32 기반 MAC과 AES-256-CBC 암호화 함수가 구현되어 있다.

```python
def mac(key, message):
    return crc32(key + message).to_bytes(4)               # [1]


def send_authenticated(key, used_nonces, message):
    nonce = secrets.token_bytes(4)
    ...
    tag = mac(key, nonce + message.encode())
    print(message)
    print(f'Note: This message was sent over an authenticated channel. Its tag is {tag.hex()} with nonce {nonce.hex()}.')


def encrypt(key_parts, message):
    iv = secrets.token_bytes(16)

    hasher = Hash(SHA256())
    for part in key_parts:
        hasher.update(part)
    key = hasher.finalize()
    ...
    cipher = Cipher(algorithms.AES256(key), modes.CBC(iv))
```

서버는 16바이트짜리 키 조각 네 개를 생성하고, 이를 순서대로 이어 붙여 SHA-256을 계산한 값을 AES-256-CBC 키로 사용한다.

처음에는 이 키로 플래그를 암호화해 보여 준다. 이후 원본 키 조각은 바로 삭제하고, 각 조각의 CRC32 체크섬만 출력한다.

```python
send_authenticated(
    mac_key,
    used_nonces,
    f'Here is the flag: {encrypt(enc_key_parts, flag).hex()}'
)

enc_key_parts_checksums = list(map(lambda kp: crc32(kp), enc_key_parts))
enc_key_parts = None

send_authenticated(
    mac_key,
    used_nonces,
    'I have forgotten my key :(\nBut here are 4 congnitive reminders of my key:'
)
send_authenticated(
    mac_key,
    used_nonces,
    str(enc_key_parts_checksums)
)
```

그 뒤 사용자에게 키 조각 네 개를 다시 제출하라고 한다. 이때 서버는 제출한 조각이 원본과 같은지 확인하지 않고, CRC32 체크섬만 비교한다.

```python
if crc32(part1) != enc_key_parts_checksums[0] or ...:
    ...
```

따라서 원본 키를 복구할 필요는 없다. 각 원본 조각과 CRC32만 같은 새로운 16바이트 값을 만들면 된다.

각 조각은 앞의 12바이트를 임의로 정하고, 마지막 4바이트를 조절하는 방식으로 구성할 수 있다.

```text
[임의의 12바이트] || [CRC32를 맞추는 4바이트]
```

고정된 입력 길이에서 CRC32는 입력 비트에 대한 GF(2) 위의 아핀 함수다. 따라서 마지막 4바이트의 각 비트가 최종 CRC에 미치는 영향을 계산해 32×32 선형계를 만들고, 이를 풀면 원하는 CRC32를 만드는 4바이트를 구할 수 있다.

하지만 키 조각을 제출하려면 다음 MAC 검사도 통과해야 한다.

```python
def mac(key, message):
    return crc32(key + message).to_bytes(4)
```

CRC32는 앞부분의 계산 결과를 초기 상태로 넘겨 이어서 계산할 수 있다.

$$
\mathrm{crc32}(A \Vert B)=\mathrm{crc32}(B,\mathrm{crc32}(A))
$$

따라서 `mac_key` 자체를 몰라도 다음 32비트 값만 알면 임의 메시지의 태그를 계산할 수 있다.

```math
x=\mathrm{crc32}(\texttt{mac\_key})
```

서버가 먼저 보내 주는 인증 메시지에서는 `nonce`, `message`, `tag`를 모두 알 수 있다. `nonce || message`를 고정하면 태그는 초기 CRC 상태 $x$에 대한 아핀 함수가 된다.

$$
\mathrm{tag}=M x\oplus c  
$$

여기서 상수항 $c$는 초기 상태로 0을 넣어 구한다. 행렬 $M$의 각 열은 초기 상태의 한 비트만 1로 설정했을 때의 결과에서 $c$를 XOR해 계산한다.

이렇게 만든 32×32 선형계를 풀면

```math
x=\mathrm{crc32}(\texttt{mac\_key})
```

를 복구할 수 있다. 서버가 인증 메시지를 여러 개 보내 주므로, 다른 메시지와 태그를 이용해 복구한 값이 맞는지 검산할 수도 있다.

이제 공개된 체크섬과 같은 CRC32를 가지는 키 조각 4개를 만들고, 복구한 CRC 상태를 이용해 해당 조각들에 대한 올바른 MAC 태그를 계산한다. nonce는 서버가 이전에 사용하지 않은 4바이트 값이면 된다.

검사를 통과하면 서버는 공격자가 제출한 새 키 조각으로 플래그를 다시 암호화한다. 공격자는 이 조각들을 직접 만들었으므로 새 AES 키를 계산해 암호문을 복호화할 수 있다.

```text
인증 메시지에서 crc32(mac_key) 복구
-> 공개된 CRC32와 같은 새 키 조각 네 개 생성
-> 새 조각들에 대한 MAC 태그 계산
-> 서버가 새 키로 플래그 재암호화
-> 알고 있는 새 키로 플래그 복호화
```
### Solve

```python
#!/usr/bin/env python3

import ast
import re
from binascii import crc32

from pwn import *
from cryptography.hazmat.primitives import ciphers, hashes, padding


NONCE = b"\0\0\0\1"
TAG_RE = re.compile(rb"tag is ([0-9a-f]+) with nonce ([0-9a-f]+)")


def solve_gf2(columns, target):
    rows = [
        [
            sum(((columns[i] >> bit) & 1) << i for i in range(32)),
            (target >> bit) & 1,
        ]
        for bit in range(32)
    ]

    row = 0

    for col in range(32):
        pivot = next(
            (i for i in range(row, 32) if (rows[i][0] >> col) & 1),
            None,
        )

        if pivot is None:
            continue

        rows[row], rows[pivot] = rows[pivot], rows[row]

        for i in range(32):
            if i != row and ((rows[i][0] >> col) & 1):
                rows[i][0] ^= rows[row][0]
                rows[i][1] ^= rows[row][1]

        row += 1

    result = 0

    for i in range(row):
        col = (rows[i][0] & -rows[i][0]).bit_length() - 1

        if rows[i][1]:
            result |= 1 << col

    return result


def invert_crc_state(data, result):
    constant = crc32(data)
    columns = [
        crc32(data, 1 << bit) ^ constant
        for bit in range(32)
    ]

    return solve_gf2(columns, result ^ constant)


def forge_part(target):
    prefix = b"\0" * 12
    state = crc32(prefix)
    constant = crc32(b"\0" * 4, state)

    columns = [
        crc32((1 << bit).to_bytes(4, "big"), state) ^ constant
        for bit in range(32)
    ]

    suffix = solve_gf2(columns, target ^ constant).to_bytes(4, "big")
    return prefix + suffix


def recv_auth(io):
    message = []

    while True:
        line = io.recvline()

        if match := TAG_RE.search(line):
            tag, nonce = match.groups()
            return (
                b"\n".join(message),
                int(tag, 16),
                bytes.fromhex(nonce.decode()),
            )

        message.append(line.rstrip())


def decrypt(data, parts):
    data = bytes.fromhex(data.decode())
    iv, ciphertext = data[:16], data[16:]

    hasher = hashes.Hash(hashes.SHA256())

    for part in parts:
        hasher.update(part)

    decryptor = ciphers.Cipher(
        ciphers.algorithms.AES256(hasher.finalize()),
        ciphers.modes.CBC(iv),
    ).decryptor()

    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()

    return unpadder.update(plaintext) + unpadder.finalize()


io = remote(args.HOST, int(args.PORT))

message1, tag1, nonce1 = recv_auth(io)
message2, tag2, nonce2 = recv_auth(io)
checksums_message, _, _ = recv_auth(io)

mac_state = invert_crc_state(nonce1 + message1, tag1)
assert crc32(nonce2 + message2, mac_state) == tag2

checksums = ast.literal_eval(checksums_message.decode())
parts = [forge_part(checksum) for checksum in checksums]

tag = crc32(
    NONCE + b"".join(parts),
    mac_state,
).to_bytes(4, "big")

io.recvuntil(b"Please remind me of my key:\n")

for i, part in enumerate(parts, 1):
    io.sendlineafter(
        f"Part {i} (hex): ".encode(),
        part.hex().encode(),
    )

io.sendlineafter(
    b"Please provide your nonce (hex): ",
    NONCE.hex().encode(),
)

io.sendlineafter(
    b"Please provide the tag of the concatenation of the nonce and the 4 parts (hex): ",
    tag.hex().encode(),
)

encrypted = re.search(rb"reward: ([0-9a-f]+)", io.recvline()).group(1)
print(decrypt(encrypted, parts).decode())
```

### Reference

- https://github.com/theonlypwner/crc32
- https://www.nayuki.io/page/forcing-a-files-crc-to-any-value
