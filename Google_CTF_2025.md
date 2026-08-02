# crypto/numerology

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/GoogleCTF/2025/crypto/numerology

### Challenge

```
.
├── __pycache__
│   └── crypto_numerology.cpython-312.pyc
├── ctf_challenge_package.json
├── flag.txt
├── init.sh
└── readme.md
```

readme 에 따르면 키와 알려진 평문과 암호문 쌍을 제공했다고 적혀있다. 

```
I have created a bunch of message/ciphertext pairs with this new technique.

I gave you the "key" to decrypt the flag, is that enough?
```

실제로 `ctf_challenge_package.json`에는 하나의 공통 평문을 서로 다른 nonce와 counter로 암호화한 샘플 1024개가 들어 있다.

```json
{
  "sample_id": "sample_n2_c10",
  "plaintext_hex": "9de16236ae1521cffe67ab68fd1325951b2a1b11b75bec946325faca2a8db02a013b9c18ddd31f168e6dd472ebccdfc7d92c85e96546e822dd7002a2691f9392",
  "ciphertext_hex": "14922d1bae1521cffe67ab68fd132595c9fe8db50ff30c906325faca486555dc160805a4ddd31f16401ab7e1ebccdfc7f0a1f6a66d46e822dd7002a2691f9392",
  "nonce_hex": "040000000000000000000000",
  "counter_int": 1024
}
}
```

샘플은 `sample_n0_c0`부터 `sample_n31_c31`까지 총 1024개다. 하나의 64바이트 평문을 생성한 뒤 32개의 nonce와 32개의 counter 조합으로 반복 암호화한다.

하지만 원본 `crypto_numerology.py`는 없고 `.pyc`만 제공되므로 PyLingual로 디컴파일해 구현을 복원했다. 

`init.sh`에서는 다음 파라미터를 확인할 수 있다.

init.sh:

```sh
ROUNDS=1
MESSAGE_SIZE=64
NUM_NONCE_VARS=32
NUM_COUNTER_VARS=32

python3 crypto_numerology.py \
    --output_file "${OUTPUT_PKG_FILE}" \
    --flag_string "${FLAG_STRING}" \
    --rounds ${ROUNDS} \
    ...
```

복원한 소스는 ChaCha20 알고리즘을 모방한 스트림 암호지만, 상태 초기화와 라운드 수가 의도적으로 단순화돼있다. 

먼저 ChaCha 상수 대신 0 네 개를 사용한다.

crypto_numerology.py:

```python
CHACHA_CONSTANTS = (1634760805, 857760878, 2036477234, 1797285236)
...
struct.zeros = (0, 0, 0, 0)                       
...
def generate_challenge_data(...):
    selected_constants = struct.zeros
```

따라서 state의 첫 4 워드는 모두 0이다.

또한 `rounds_to_execute`가 1이므로 전체 quarter round 중 첫 번째 연산만 실행된다.

```python
qr_operations_sequence = [
    lambda s: mix_bits(s, 0, 4, 8, 12),
    lambda s: mix_bits(s, 1, 5, 9, 13),
    ...
]

for i in range(rounds_to_execute):
    qr_operations_sequence[i](state)
```

키 역시 8개 워드 중 절반만 채워진다.

```python
def construct_structured_key(active_material_hex: str) -> bytes:
    key_words_int = [0] * 8
    ...
    key_words_int[1] = get_am_word()
    key_words_int[3] = get_am_word()
    key_words_int[4] = get_am_word()
    key_words_int[6] = get_am_word()
```

따라서 결국 실행되는 연산은 `mix_bits(s, 0, 4, 8, 12)` 하나 뿐이고, 그 입력은 다음과 같다.

```text
a = state[0]  = 0                
b = state[4]  = key word 0 = 0   
c = state[8]  = key word 4       
d = state[12] = counter
```

$a$  = $b$ = $0$ 이므로 quarter round의 앞부분은 다음과 같이 단순화된다.

$$
a \leftarrow 0,\quad d \leftarrow \mathrm{rotl}_{16}(\mathrm{ctr})
$$

$$
\quad c \leftarrow K_4 + \mathrm{rotl}_{16}(\mathrm{ctr})
$$

$$
b \leftarrow \mathrm{rotl}_{12}(K_4 + \mathrm{rotl}_{16}(\mathrm{ctr})) 
$$

초기 상태를 다시 더하는 마지막 단계에서도 `state[0]`의 초기값은 0이므로, 키스트림의 첫 워드는 다음과 같다.

```math
w_0 = \mathrm{rotl}_{12}\!\left(K_4 + \mathrm{rotl}_{16}(\mathrm{ctr})\right)
```

$K_4$ 는 주어진 키의 17번째부터 20번째 바이트이고, 플래그가 `CTF{` 로 시작하므로 암호문 앞 4바이트와 XOR하면 $w_0$ 를 구할수 있다. 이후 식을 역산하면 counter가 바로 복구된다.

```math
\mathrm{ctr} = \mathrm{ror}_{16}\!\left(\mathrm{ror}_{12}(w_0) - K_4\right)
```

nonce는 `state[13:16]` 에 들어가는데 실행되는 quarter round가 이 인덱스를 건드리지 않는다. 따라서 nonce는 키스트림의 마지막 12바이트, 즉 52번째부터 63번째 바이트에만 영향을 준다. 플래그가 52바이트 이하라면 nonce를 복구할 필요 없이 0으로 두어도 복호화된다.

결국 readme에서 언급된 평문 암호문 쌍 데이터는 사용할 필요가 없다. CTF{...} 와 주어진 키 만으로 counter를 복구한 뒤 키스트림을 다시 생성하면 된다. 

### Solve

```python
import struct

MASK = 0xFFFFFFFF
FLAG_PREFIX = b"CTF{"

"""
ctf_challenge_package.json

cipher_parameters:

"key": "000000005c5470020000000031f4727bf7d4923400000000e7bbb1c900000000"

"common_plaintext": "9de16236ae1521cffe67ab68fd1325951b2a1b11b75bec946325faca2a8db02a013b9c18ddd31f168e6dd472ebccdfc7d92c85e96546e822dd7002a2691f9392"
	
"flag_ciphertext": "692f09e677335f6152655f67304e6e40141fa702e7e5b95b46756e63298d80a9bcbbd95465795f21ef0a"

"""

KEY = bytes.fromhex("000000005c5470020000000031f4727bf7d4923400000000e7bbb1c900000000")

FLAG_CIPHERTEXT = bytes.fromhex("692f09e677335f6152655f67304e6e40141fa702e7e5b95b46756e63298d80a9bcbbd95465795f21ef0a")

def rol(value, count):
    return ((value << count) & MASK) | (value >> (32 - count))


def ror(value, count):
    return (value >> count) | ((value << (32 - count)) & MASK)


def quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & MASK
    state[d] = rol(state[d] ^ state[a], 16)

    state[c] = (state[c] + state[d]) & MASK
    state[b] = rol(state[b] ^ state[c], 12)

    state[a] = (state[a] + state[b]) & MASK
    state[d] = rol(state[d] ^ state[a], 8)

    state[c] = (state[c] + state[d]) & MASK
    state[b] = rol(state[b] ^ state[c], 7)


def make_block(key, nonce, counter):
    state = [0] * 16
    state[4:12] = struct.unpack("<8I", key)
    state[12] = counter
    state[13:16] = struct.unpack("<3I", nonce)

    initial = state.copy()
    quarter_round(state, 0, 4, 8, 12)

    state = [
        (current + original) & MASK
        for current, original in zip(state, initial)
    ]

    return struct.pack("<16I", *state)


def recover_counter(key, ciphertext):
    first_keystream_word = struct.unpack(
        "<I",
        bytes(c ^ p for c, p in zip(ciphertext, FLAG_PREFIX)),
    )[0]

    key_word4 = struct.unpack("<I", key[16:20])[0]

    return ror(
        (ror(first_keystream_word, 12) - key_word4) & MASK,
        16,
    )


counter = recover_counter(KEY, FLAG_CIPHERTEXT)

keystream = make_block(KEY, b"\x00" * 12, counter)

flag = bytes(
    ciphertext_byte ^ keystream_byte
    for ciphertext_byte, keystream_byte in zip(FLAG_CIPHERTEXT, keystream)
)

print(flag.decode())
```

### Reference

- https://pylingual.io/
- https://medium.com/better-programming/analysis-of-compiled-python-files-629d8adbe787
- https://xilinx.github.io/Vitis_Libraries/security/2019.2/guide_L1/internals/chacha20.html