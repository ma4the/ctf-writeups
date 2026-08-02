# crypto/Tales from the Crypt

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/PlaidCTF/2025/crypto/TaLeS_from_the_Crypt

```text
.
├── Dockerfile
├── capture.pcap
├── requirements.txt
├── server.py
└── util.py
```

### Challenge

서버는 HTTPS로 동작하지만, 현재 `/flag`에 접근하면 플래그가 이미 사라졌다는 메시지만 반환한다. 대신 문제에서는 플래그가 남아 있던 시점의 트래픽인 `capture.pcap`을 제공한다.

목표는 다음과 같다.

1. 동작 중인 서버를 fault oracle로 사용해 RSA 개인키를 복구한다.
2. 복구한 키로 PCAP에 기록된 TLS 세션을 복호화한다.
3. 과거 `/flag` 응답에서 플래그를 얻는다.
    

먼저 PCAP에 저장된 TLS handshake를 확인했다.

```bash
tshark -r capture.pcap \
  -Y 'tcp.port == 1337 && (tls.handshake.type == 2 || tls.handshake.type == 16)' \
  -T fields \
  -E header=y \
  -e frame.number \
  -e tcp.stream \
  -e tls.handshake.type \
  -e tls.handshake.version \
  -e tls.handshake.ciphersuite \
  -e tls.handshake.epms_len
```

```text
frame.number  tcp.stream  tls.handshake.type  tls.handshake.version  tls.handshake.ciphersuite  tls.handshake.epms_len
20537         72          2,11,14             0x0303                 0x009d
20539         72          16                                                                  256
20912         74          2,11,14             0x0303                 0x009d
20914         74          16                                                                  256
```

Stream 72와 74에서 동일한 형태의 handshake가 확인된다. `0x0303`은 TLS 1.2, `0x009d`는 `TLS_RSA_WITH_AES_256_GCM_SHA384`를 의미한다. Type `16`은 `ClientKeyExchange`이며, `epms_len=256`은 여기에 포함된 RSA 암호문의 길이가 256바이트임을 뜻한다.

인증서의 공개키 크기도 PCAP에서 확인할 수 있다.

```bash
tshark -r capture.pcap \
  -Y 'frame.number == 20912' \
  -T fields -e tls.handshake.certificate |
cut -d, -f1 | xxd -r -p > cert.der

openssl x509 -inform DER -in cert.der -pubkey -noout |
openssl pkey -pubin -text -noout | head -n 1
```

```text
Public-Key: (2048 bit)
```

따라서 `ClientKeyExchange`에는 2048비트 RSA 공개키로 암호화된 PreMaster Secret이 들어 있다.

이 cipher suite는 정적 RSA key exchange를 사용한다. 클라이언트는 48바이트 PreMaster Secret을 서버 인증서의 RSA 공개키로 암호화해 전송한다.

```math
c=\text{RSAES-PKCS1-v1\_5-Encrypt}\bigl((N,e),PMS\bigr)
```

서버는 개인키로 이를 복호화한 뒤, `ClientRandom`과 `ServerRandom`을 이용해 `master_secret`을 계산한다.

```math
master\_secret=
\mathrm{PRF}
\left(
PMS,
\text{"master secret"},
ClientRandom\parallel ServerRandom
\right)
```

이후 `master_secret`에서 TLS 레코드 암호화에 사용할 키와 IV를 파생한다.

따라서 서버의 RSA 개인키를 복구하면 PCAP의 `ClientKeyExchange`에서 PreMaster Secret을 복원하고, 과거 TLS 세션의 암호화 키를 다시 계산할 수 있다.

이제 남은 문제는 동작 중인 서버에서 RSA 개인키를 복구하는 것이다. 취약점은 `util.py`의 `get_ctx()`에 있다.

### `util.py` Analysis

```python
def get_ctx(sock) -> SSL.Context:
    if select([sock], [sock], [sock], 0.2)[-1]:
        [k] = sock.recv(1, 1)
        return ctx_with_key(
            "cert.pem",
            [*p[:2], p[2] ^ (randbits(3) << 3 * k), *p[3:]],
        )
    return default_ctx
```

`select()`의 세 번째 리스트는 exceptional condition이 발생한 socket을 반환한다. TLS handshake 전에 한 바이트를 `MSG_OOB`로 보내면 서버는 이를 `k`로 읽고, 개인 지수 `d`의 `k`번째 3비트 블록을 변조한 RSA 키를 생성한다.

```python
sock = socket.create_connection((HOST, PORT))
sock.send(bytes([k]), socket.MSG_OOB)
# 같은 socket으로 TLS handshake를 시작한다.
```

코드는 `randbits(3)`으로 만든 3비트 난수를 `k`번째 블록 위치로 이동한 뒤 `d`와 XOR한다. `k=0`이면 비트 0부터 2, `k=1`이면 비트 3부터 5가 선택된다.

복구 대상인 `k`번째 3비트 블록의 원래 값을 $w_k$, 블록의 시작 위치를 $B_k$, XOR되는 난수를 $\rho$라고 두자.

$$  
B_k=2^{3k}  
$$

$$  
w_k=\left\lfloor\frac{d}{B_k}\right\rfloor\bmod 8  
$$

```math
\rho\in\{0,1,\ldots,7\}
```



XOR 이후 블록 값은 $w_k\oplus\rho$가 된다. 원래 값과의 차이를 $\Delta$라고 두면,

$$  
\Delta=(w_k\oplus\rho)-w_k  
$$

변조된 개인 지수는 다음과 같이 표현할 수 있다.

$$  
d'=d+\Delta B_k  
$$


한 연결에서는 동일한 변조 지수 $d'$가 계속 사용된다. `k`는 한 바이트이므로 $0\le k\le255$이며, 각 값은 `d`의 3비트 블록 하나를 선택한다. 따라서 `k`를 0부터 255까지 바꾸면 비트 0부터 767까지, 즉 `d`의 하위 768비트를 대상으로 fault를 주입할 수 있다.

PCAP에 기록된 과거 세션은 이미 종료되었으므로 fault oracle로 사용할 수 없다. 대신 동작 중인 서버와 별도의 TLS 세션을 새로 맺고, 클라이언트가 제안하는 cipher suite를 `ECDHE-RSA`로 제한해 서버가 변조된 개인 지수 $d'$로 서명하도록 유도한다.

과거 세션의 정적 RSA key exchange에서는 서버의 RSA 개인키가 PreMaster Secret 복호화에 사용되었다. 반면 `ECDHE-RSA`에서는 같은 RSA 개인키가 `ServerKeyExchange`의 임시 ECDHE 파라미터에 서명하는 데 사용된다. 이 서명은 클라이언트가 입력값과 출력값을 모두 알 수 있어 fault를 분석하기에 적합하다.

또한 서명 알고리즘으로 `rsa_pkcs1_sha256`을 선택하면 서버는 다음 handshake 값을 SHA-256으로 해시한 뒤 RSA PKCS#1 v1.5 형식으로 서명한다.

$$  
T=  
ClientRandom\parallel  
ServerRandom\parallel  
ServerKeyExchange.params  
$$

```math
m=\text{EMSA-PKCS1-v1\_5-ENCODE}
\left(T,\ k;\ \text{Hash}=\text{SHA256}\right)
```

이 값들은 모두 클라이언트가 알고 있고, PKCS#1 v1.5 서명에는 무작위 salt가 없다. 따라서 클라이언트는 RSA 연산의 입력 $m$을 정확히 재구성할 수 있다.

```
openssl s_client \
  -connect HOST:PORT \
  -tls1_2 \
  -cipher ECDHE-RSA-AES256-GCM-SHA384 \
  -sigalgs rsa_pkcs1_sha256 \
  -msg
```

위 명령은 선택한 cipher suite와 서명 알고리즘에서 `ServerKeyExchange` 서명이 생성되는지 확인하기 위한 것이다. 실제 exploit에서는 TCP 연결을 만든 뒤 먼저 `k`를 OOB 데이터로 보내고, 같은 연결에서 TLS handshake를 시작한다. 서버는 이때 개인 지수의 일부가 변조된 $d'$(RSA 개인키)를 만들고, 해당 연결에서는 계속 같은 $d'$를 사용한다.

이후 OpenSSL의 RSA blinding을 제거하기 위해 동일한 개인 지수 $d'$로 생성된 서명 두 개를 얻어야 한다. 새 TCP 연결을 만들면 새로운 fault가 적용될 수 있기 때문에, 첫 handshake가 끝난 뒤 반드시 같은 TLS 연결에서 renegotiation을 해야한다. 

> TLS renegotiation은 이미 수립된 TLS 연결에서 handshake를 다시 수행하는 기능이다. `openssl s_client`에서는 첫 handshake가 끝난 뒤 `R`을 입력해 TLS 1.2 renegotiation을 시작할 수 있다.

최초 handshake와 renegotiation handshake는 동일한 TLS 연결에서 같은 faulted RSA 키를 사용하므로, 두 `ServerKeyExchange` 서명에 동일한 개인 지수 $d'$가 적용된다.

RSA blinding이 없다면 서버가 반환하는 faulted signature는 다음과 같다.

$$  
s=m^{d'}\bmod N  
$$

이 형태라면 후보 fault 크기 $\Delta$를 직접 대입해 검증할 수 있다. 그러나 OpenSSL은 RSA 개인키 연산에 blinding을 적용하므로, 실제 서명에는 알 수 없는 난수 항이 포함된다.

관련 동작은 OpenSSL 3.0의 [`rsa_ossl_private_encrypt()`](https://github.com/openssl/openssl/blob/openssl-3.0/crypto/rsa/rsa_ossl.c)에서 확인할 수 있다.

```c
if (!rsa_blinding_convert(blinding, f, unblind, ctx))
    goto err;

if (!rsa->meth->rsa_mod_exp(ret, f, rsa, ctx))
    goto err;

if (!rsa_blinding_invert(blinding, ret, unblind, ctx))
    goto err;
```

Blinding 난수를 $a$라고 하자. OpenSSL은 입력에 곱할 값과 결과에서 제거할 값을 다음과 같이 생성한다.

$$  
A=a^e\bmod N,\qquad A_i=a^{-1}\bmod N  
$$

따라서 첫 번째 서명은 다음 형태가 된다.

$$  
s_1=\left(m_1a^e\right)^{d'}a^{-1}\bmod N  
$$

정상적인 개인 지수 $d$에서는 RSA 관계식에 의해 blinding 항이 상쇄된다. 그러나 변조된 개인 지수 $d'$에서는 이 관계가 성립하지 않으므로, 서명 결과에 $a$에 관한 항이 남는다.

OpenSSL은 첫 번째 연산 이후 같은 blinding 값을 그대로 재사용하지 않고, `BN_BLINDING_update()`에서 $A$와 $A_i$를 각각 제곱한다.

```c
if (b->counter == -1)
    b->counter = 0;
else if (!BN_BLINDING_update(b, ctx))
    return 0;
```

```c
if (!bn_mul_mont_fixed_top(b->Ai, b->Ai, b->Ai, b->m_ctx, ctx)
    || !bn_mul_mont_fixed_top(b->A, b->A, b->A, b->m_ctx, ctx))
    goto err;
```

따라서 같은 연결에서 TLS renegotiation을 수행해 얻은 두 번째 서명에는 $a^{2e}$와 $a^{-2}$가 사용된다.

$$  
s_2=\left(m_2a^{2e}\right)^{d'}a^{-2}\bmod N  
$$

두 handshake는 같은 변조된 개인 지수 $d'$를 사용한다. 또한 첫 번째 서명을 제곱하면 blinding 항의 차수가 두 번째 서명과 맞아진다. 이를 이용해 두 서명을 다음과 같이 결합한다.

$$  
m=m_1^2m_2^{-1}\bmod N  
$$

$$  
s=s_1^2s_2^{-1}\bmod N  
$$

실제로 대입하면 blinding 항이 모두 소거된다.

```math
\begin{aligned} s &= \frac{ \left(m_1a^e\right)^{2d'}a^{-2} }{ \left(m_2a^{2e}\right)^{d'}a^{-2} } \bmod N \\ &= \left(m_1^2m_2^{-1}\right)^{d'} \bmod N \\ &= m^{d'} \bmod N \end{aligned}
```

즉, 두 서명을 결합해 OpenSSL의 blinding을 제거하면 원래 필요했던 다음 형태를 얻을 수 있다. 

$$  
s=m^{d'}\bmod N  
$$

변조된 개인 지수는

$$  
d'=d+\Delta B_k  
$$

였으므로, fault가 들어간 현재 서명은 다음과 같다.

$$  
s=m^{d+\Delta B_k}\bmod N  
$$

지수법칙에 따라 이는 다음처럼 나눌 수 있다.

$$  
s
=
m^d\cdot m^{\Delta B_k}  
\bmod N  
$$

즉 정상 서명 $m^d$에 fault 항 $m^{\Delta B_k}$가 곱해진 형태다.

여기서 $\Delta B_k$가 fault로 인해 지수에 추가된 부분이다. 따라서 $\Delta$를 알아내려면 이 부분을 반대로 제거해 정상 서명 $m^d$로 되돌리면 된다.

한 번의 fault는 3비트 값만 바꾸므로 원래 값과 변조된 값의 차이 $\Delta$는 다음 범위에 있다.

$$  
-7\le\Delta\le7  
$$

따라서 가능한 fault 크기 후보는 15개뿐이다. 

실제 $\Delta$와 구분하기 위해 시험할 후보를 $j$라고 두자. 

또한 후보 $j$만큼 fault를 제거해 본 보정 서명값을 $\hat{s}_j$로 정의한다.

$$
\hat{s}_j := s \cdot m^{-jB_k} \bmod N
$$

이제 여기 $s$ 자리에 원래 식을 대입한다.

$$
s=m^d\cdot m^{\Delta B_k}\bmod N
$$

따라서


```math
\begin{aligned}
\hat{s}_j
&= m^{d+\Delta B_k}\cdot m^{-jB_k} \\
&= m^{d+(\Delta-j)B_k} \pmod{N}
\end{aligned}
```

 각 후보 $j$가 실제 fault 크기 $\Delta$와 같으면 추가된 지수 부분이 정확히 상쇄된다.

```math
\begin{aligned}
\hat{s}_{\Delta}
&= m^{d+(\Delta-\Delta)B_k} \\
&= m^d \pmod{N}
\end{aligned}
```

이렇게 정상 RSA 서명으로 돌아오면 실제 공개키로 검증해볼 수 있다.

$$
\hat{s}_{\Delta}^{\,e}\equiv m \pmod{N}
$$

따라서 $j=-7,\ldots,7$을 모두 시험하고, 공개키 검증식을 만족하는 후보를 해당 연결의 fault 크기 $\Delta$로 선택한다.

하지만 각 연결에서 발생한 fault 크기 $\Delta$를 구한다고 원래 3비트 값을 바로 알 순 없다. $\Delta$는 원래 3비트 값 $w_k$ 자체가 아니라, XOR 이후 값이 원래 값에서 얼마나 변했는지를 나타내기 때문이다. 

원래 3비트 값은 $w_k$이고, 서버가 새로 생성한 3비트 난수는 $\rho$다. XOR 이후의 값은 $w_k\oplus\rho$이므로, fault 크기는 다음과 같다.

$$
\Delta=(w_k\oplus\rho)-w_k
$$

예를 들어 $w_k=5$이고 XOR 이후 값이 $2$라면,

$$
\Delta=2-5=-3
$$

이다. 하지만 $\Delta=-3$이라는 사실만으로는 원래 값이 $5$였는지 바로 알 수 없다. 다른 원래 값에서도 같은 차이가 나올 수 있기 때문이다.

따라서 같은 $k$로 여러 번 새 연결을 만든다. 연결할 때마다 새로운 난수 $\rho\in\lbrace 0,\ldots,7\rbrace$가 선택되므로, XOR 이후 값 $w_k\oplus\rho$도 $0$부터 $7$까지의 값을 모두 가질 수 있다.

원래 값이 $w_k$로 고정되어 있으므로 가능한 fault 크기는 다음과 같다.

```math
\left\{ (w_k\oplus\rho)-w_k \mid \rho\in\{0,\ldots,7\} \right\} = \{-w_k,\ldots,7-w_k\}
```

예를 들어 $w_k=5$라면 XOR 이후 값은 $0$부터 $7$까지 가능하므로, $\Delta$는 다음 범위를 갖는다.

```math
\Delta\in\{-5,-4,-3,-2,-1,0,1,2\}
```

이 중 최솟값은 XOR 이후 값이 $0$일 때 나온다.

$$ \min(\Delta) = 0-w_k = -w_k $$

따라서 최솟값을 관측하면 원래 값을 복구할 수 있다.

$$
w_k=-\min(\Delta)
$$

마찬가지로 최댓값은 XOR 이후 값이 $7$일 때 나온다.

$$
\max(\Delta)=7-w_k
$$

따라서 최댓값을 관측한 경우에도 원래 값을 구할 수 있다.

$$
w_k=7-\max(\Delta)
$$

즉, 한 연결에서는 이번에 발생한 변화량 $\Delta$만 얻고, 같은 $k$로 여러 번 반복해 변화량의 최솟값이나 최댓값을 관측하면 원래 3비트 값 $w_k$를 알아낼 수 있다.

이 과정을 $k=0,\ldots,255$에 반복하면 개인 지수의 3비트 조각 256개를 복구할 수 있다.

이를 원래 위치에 이어 붙이면 다음 값을 복구할 수 있다.

$$
d_0=\sum_{k=0}^{255}w_k2^{3k}
$$

즉, 개인 지수 $d$의 하위 768비트를 얻는다.

$$  
d_0  
\equiv  
d  
\pmod{2^{768}}
$$

### Partial RSA key recovery

Fault oracle로 복구한 값은 개인 지수 전체가 아니라 연속된 하위 768비트다.

$$
d_0=d\bmod 2^{768}
$$

이후 과정은   [survey §4.2.9 *Partial recovery of RSA d from least significant bits*](https://eprint.iacr.org/2020/1506.pdf) 이 논문의 내용을 적용하면 된다.

> “the least significant $t$ bits of $d$ ... can be transformed into knowledge ... of $p$”

논문이 설명하는 변환을 정리하면 다음과 같다.

$$
d\bmod 2^t
\longrightarrow
(p+q)\bmod 2^t
\longrightarrow
p\bmod 2^t
\xrightarrow{\text{Coppersmith}}
p
$$

요약하면 $d$의 하위 $t$비트를 먼저 $p+q$와 $p$의 하위 $t$비트에 관한 정보로 변환한 뒤, Coppersmith 기법으로 전체 소수 $p$를 복구하는 방식이다. 

논문은 일반적인 RSA 관계식에서 시작한다.

$$ ed-1 = \kappa\varphi(N) = \kappa(p-1)(q-1) $$

$$
(p-1)(q-1)=N-(p+q)+1
$$

따라서 $S=p+q$로 두면 다음과 같다.

$$ ed-1 = \kappa(N-S+1) $$

이 식을 $2^t$를 법으로 보면 개인 지수의 하위 $t$비트만으로도 관계가 유지된다.

$$ ed_0-1 \equiv \kappa(N-S+1) \pmod{2^t} $$

일반적으로 $d<\varphi(N)$이므로 $\kappa<e$이며, 이 문제의 공개 지수는 $e=65537$이므로 가능한 $\kappa$를 모두 열거할 수 있다. 각 $\kappa$에 대해 위 선형 합동식을 풀면 $S=p+q\bmod 2^t$의 후보를 얻는다.

#### $\lambda(N)$함수에 대한 보정

이 챌린지의 개인 지수는 위 논문의 사례와 다르게 $\varphi(N)$이 아니라 $\lambda(N)$에 대한 역원으로 생성된다. 

$$
\lambda(N)=\mathrm{lcm}(p-1,q-1)
$$

따라서 어떤 정수 $\kappa$에 대해 다음이 성립한다.

$$
ed-1=\kappa\lambda(N)
$$

여기서

$$
g=\gcd(p-1,q-1)
$$

라고 두면,

$$
\lambda(N)=\frac{(p-1)(q-1)}{g}
$$

이므로 분모를 없앤 정수 관계는 다음과 같다.

$$
g(ed-1)=\kappa(p-1)(q-1)
$$

따라서 논문의 합동식은 이 챌린지에서 다음과 같이 바뀐다.

$$
g(ed_0-1)
\equiv
\kappa(N-S+1)
\pmod {2^{768}}
$$

$p$와 $q$는 홀수이므로 $p-1$과 $q-1$은 모두 짝수이며, 따라서 $g\ge2$다. 이 문제에서는 가장 작은 가능한 값인 $g=2$를 가정했을 때 실제 인수로 이어지는 해가 나왔다. 이는 사전에 증명한 값이 아니라, 마지막에 복구한 후보가 $N$을 실제로 나누는지 확인하여 검증한 것이다.

또한 $0<d<\lambda(N)$이므로

$$  
1\le\kappa<e  
$$

이며, 이 문제에서는 $e=65537$이므로 가능한 $\kappa$를 모두 열거할 수 있다.


앞의 합동식을 $S$에 대해 정리하면 다음과 같다.

$$  
\kappa S  
\equiv  
\kappa(N+1)-g(ed_0-1)  
\pmod{2^{768}}  
$$

다만 $\kappa$가 짝수이면 modulo $2^{768}$에서 역원을 가지지 않으므로, 단순히 양변에 $\kappa^{-1}$을 곱할 수 없다. 이를 일반적인 선형 합동식

$$  
ax  
\equiv  
b  
\pmod M  
$$

으로 풀어야 한다.

$h=\gcd(a,M)$라고 하면 $h\nmid b$인 경우에는 해가 없다. 반대로 $h\mid b$이면 식 전체를 $h$로 나누어 다음 합동식을 푼다.

$$  
\frac{a}{h}x  
\equiv  
\frac{b}{h}  
\pmod{\frac{M}{h}}  
$$

이 합동식에서 얻은 해를 다시 modulo $M$으로 확장하면 가능한 $S$ 후보들을 얻을 수 있다. 잘못된 $(g,\kappa,S)$ 후보는 이 단계에서 해를 갖지 않거나, 이후의 modular root lifting과 Coppersmith 단계에서 실제 인수로 이어지지 않아 제거된다.

#### $S=p+q$에서 $p$의 하위 비트 복구

$N=pq$, $S=p+q$이므로 $p$와 $q$는 다음 다항식의 두 근이다.

$$  
f(X)=X^2-SX+N  
$$

따라서 $p$의 하위 768비트 $p_0$는 다음 이차 합동식을 만족한다.

$$  
p_0^2-Sp_0+N  
\equiv  
0  
\pmod{2^{768}}  
$$

이 합동식은 해의 하위 비트를 한 비트씩 확장하면서 가능한 후보를 검사하는 방식으로 풀 수 있다.

현재 modulo $2^i$에서의 해가 $a$라면, 같은 하위 $i$비트를 갖는 modulo $2^{i+1}$의 후보는 다음 두 개뿐이다.

$$  
a,\qquad a+2^i  
$$

두 후보를 각각 대입해 다음 식을 만족하는 값만 남긴다.

$$  
f(c)  
\equiv  
0  
\pmod{2^{i+1}}  
$$

이 과정을 768비트까지 반복하면 $p\bmod 2^{768}$의 후보를 얻을 수 있다.

```python
roots = [1]  # p는 홀수

for i in range(1, 768):
    next_roots = []
    modulus = 1 << (i + 1)

    for root in roots:
        for candidate in (root, root + (1 << i)):
            if (candidate**2 - S * candidate + N) % modulus == 0:
                next_roots.append(candidate)

    roots = next_roots
```

즉, 각 단계에서 다음 비트를 0 또는 1로 가정한 두 후보를 검사하고, 합동식을 만족하는 branch만 유지하는 방식이다.

#### Coppersmith로 전체 $p$ 복구

2048비트 RSA에서 $p$는 약 1024비트다. 앞 단계에서 $p$의 하위 768비트 $p_0$를 복구했으므로, 남은 상위 부분은 약 256비트다. 따라서 $p$를 다음과 같이 나타낼 수 있다.

$$  
p=p_0+2^{768}x  
$$

$$  
|x|<2^{256}  
$$

다음 일차 다항식을 정의하자.

$$  
F(x)=p_0+2^{768}x  
$$

실제 상위 비트에 해당하는 값을 $x_0$라고 하면,

$$  
F(x_0)=p  
$$

이고 $p$는 $N$의 약수이므로 다음이 성립한다.

$$  
F(x_0)\equiv0\pmod p  
$$

즉 $x_0$는 $N$의 약수 $p$에 대해 위 합동식을 만족하는 작은 값이며, Coppersmith의 small root 기법으로 복구할 수 있다. sage의 small_roots() 를 쓰면 된다. 

```python
PR.<x> = PolynomialRing(Zmod(N))
f = (p0 + 2^768 * x).monic()

for root in f.small_roots(X=2^256, beta=0.5):
    p = gcd(Integer(p0 + 2^768 * root), N)
    if 1 < p < N:
        q = N // p
        break
```

`X=2^256`은 미지의 상위 부분 $x$에 대한 범위다.

$$  
|x|<2^{256}  
$$

`beta=0.5`는 다항식의 근이 $N$ 전체가 아니라, 크기가 적어도 약 $N^{1/2}$인 약수 $p$에 대해 성립한다는 조건을 나타낸다.

실제 근 $x_0$를 찾으면

$$  
p=p_0+2^{768}x_0  
$$

이므로, 이를 $N$과 `gcd`하여 실제 인수 $p$를 얻고

$$  
q=\frac{N}{p}  
$$

로 나머지 인수도 복구할 수 있다.

### Solve 

최종적으로 복구한 $p$와 $q$로 정상 개인 지수 $d$를 다시 계산한 뒤 PEM 파일로 저장한다.

```python
lam = lcm(p - 1, q - 1)
d = pow(e, -1, lam)

key = RSA.construct((N, e, d, p, q))
open("recovered.pem", "wb").write(key.export_key())
```

이 PEM 파일을 Wireshark의 TLS RSA key list에 등록하면, PCAP에 저장된 `ClientKeyExchange`를 복호화해 PreMaster Secret과 TLS 세션 키를 다시 계산할 수 있다. 이후 암호화되어 있던 `Application Data`가 HTTP 요청과 응답으로 해석되며, 과거 `/flag` 응답에서 플래그를 확인할 수 있다. 

전체 exploit 흐름은 다음과 같다.

1. PCAP의 서버 인증서에서 공개키 $(N,e)$를 추출한다
2. 각 $k$에 대해 OOB byte를 보내 개인 지수의 $k$번째 3비트 블록에 fault를 주입한다 
3. 같은 TLS 연결에서 최초 handshake와 renegotiation을 수행해 동일한 $d'$로 생성된 서명 두 개를 얻는다
4. 두 서명을 결합해 RSA blinding을 제거하고, 해당 연결의 fault 크기 $\Delta$를 구한다
5. 같은 $k$로 여러 번 관측한 $\Delta$에서 원래 3비트 값 $w_k$를 복구한다
6. 모든 3비트 조각을 이어 붙여 $d_0=d\bmod 2^{768}$을 얻는다
7. Survey §4.2.9의 방법으로 $d_0$에서 $p\bmod 2^{768}$의 후보를 구한다
8. Coppersmith의 small root 기법으로 전체 $p$와 $q$를 복구하고, 정상 개인 지수값 $d$를 다시 계산한다
9. 복구한 RSA 개인키로 PCAP의 TLS 세션을 복호화해 과거 `/flag` 응답을 확인한다 

### Reference
- [OpenSSL 3.0 `rsa_ossl_private_encrypt`](https://github.com/openssl/openssl/blob/openssl-3.0/crypto/rsa/rsa_ossl.c)
- [OpenSSL 3.0 `BN_BLINDING_convert_ex`, `BN_BLINDING_update`](https://github.com/openssl/openssl/blob/openssl-3.0/crypto/bn/bn_blind.c)
- [De Micheli, Heninger, *Survey: Recovering cryptographic keys from partial information, by example*](https://eprint.iacr.org/2020/1506.pdf)
- [Boneh, Durfee, Frankel, *An attack on RSA given a small fraction of the private key bits*](https://crypto.stanford.edu/~dabo/pubs/abstracts/bits_of_d.html)
- [SageMath, `small_roots()` documentation](https://doc.sagemath.org/html/en/reference/polynomial_rings/sage/rings/polynomial/polynomial_modn_dense_ntl.html)
- [Saptarishi, *Hensel Lifting over prime powers*](http://www.cmi.ac.in/~ramprasad/lecturenotes/comp_numb_theory/lecture26.pdf)
- [joseph, *Plaid CTF 2025 - Tales from the Crypt*](https://jsur.in/posts/2025-04-07-plaid-ctf-2025-tales-from-the-crypt/)
