# misc/RSAJail3

### Challenge

```python
from subprocess import Popen, PIPE, DEVNULL
from Crypto.Util.number import getPrime
from secret import fname, flag
import time, string, secrets, os

def keygen():
    pr = Popen(['python3', '-i'], stdin=PIPE, stdout=DEVNULL, stderr=DEVNULL, text=True, bufsize=1)

    p, q = getPrime(1024), getPrime(1024)
    N, e = p * q, 0x10001
    m = secrets.randbelow(N)
    c = pow(m, e, N)

    pr.stdin.write(f"{(N, p, c) = }\n")
    pr.stdin.write(f"X = lambda m: open('{fname}', 'w').write(str(m))\n")
    # X marks the spot!

    return pr, m

def verify(pr, m, msg):
    time.sleep(1)

    assert int(open(fname, 'r').read()) == m
    os.remove(fname)
    pr.kill()

    print(msg)

# Example!
pr, m = keygen()
example = [
    "q = N // p",
    "phi = (p - 1) * (q - 1)",
    "d = pow(0x10001, -1, phi)",
    "m = pow(c, d, N)",
    "X(m)"
]

for code in example:
    pr.stdin.write(code + '\n')

verify(pr, m, "I showed you how RSA works, try yourself!")


# Your turn!
pr, m = keygen()
while code := input(">>> "):
    if (len(code) > 3) or any(c == "\\" or c not in string.printable for c in code):
        print('No hack :(')
        continue
    pr.stdin.write(code + '\n')

verify(pr, m, flag)
```

서버는 `python3 -i`로 실행한 Python REPL에 사용자 입력을 전달한다. 목표는 RSA 암호문을 복호화한 뒤 `X(m)`을 호출하여 정답을 파일에 기록하는 것이다.

초기 상태에서 REPL에 정의되어 있는 변수는 `N`, `p`, `c`, `X`뿐이다.

한편 Python REPL에서는 괄호(`(`, `[`, `{`)가 닫히지 않은 상태라면, 이후 입력을 implicit line joining으로 간주해 하나의 표현식으로 계속 이어서 파싱한다.

`\`를 이용한 명시적인 line continuation은 필터링되지만, 괄호를 이용한 implicit line joining은 차단되지 않는다. 따라서 이를 이용하면 긴 표현식을 여러 줄에 나누어 작성할 수 있다.

예를 들어

```python
655
37
```

은 `65537`이 아니라 NUMBER 토큰 두 개로 파싱되므로 사용할 수 없다.

따라서 RSA 공개지수 `65537`은

```python
1<<16|1
```

처럼 여러 토큰으로 구성된 식으로 만들어야 한다. (`e` 변수 역시 REPL에 존재하지 않기 때문에 직접 계산해서 정의해야 한다.)

모든 코드를 입력한 뒤 **빈 줄**을 보내면 REPL 입력이 종료되고 `verify()`가 실행된다. 파일에 기록한 값이 실제 복호화 결과 `m`과 일치하면 플래그를 얻을 수 있다. 
### Solve

```python
q=(
N//
p)

i=(
p-1
)*(
q-1
)

f=(
pow
)

e=(
1<<
16|
1)

d=(
f(
e,
-1,
i))

m=(
f(
c,
d,
N))

X(m
)
```

---

# **misc/RSAJail2**

### **Challenge**

RSAJail-3와 동일한 구조지만, 이번에는 입력 제한이 한 줄당 최대 2바이트이다.

```python
if (len(code) > 2) or any(c == "\\" or c not in string.printable for c in code):
```

RSAJail-3에서는 `pow`를 그대로 사용할 수 있었지만, 이번에는 `pow`가 3글자이므로 사용할 수 없다.

예를 들어

```python
po
w
```

처럼 나누어 입력하면 `pow`라는 하나의 식별자가 아니라 `po`, `w` 두 개의 NAME 토큰으로 파싱되어 문법 오류가 발생한다.

또한 2글자 이하의 내장 함수도 사실상 `id` 정도뿐이며, 문자열 역시 `''` 정도만 만들 수 있어 이를 이용한 우회도 어렵다.

RSA 복호화는 원래 다음 두 연산으로 이루어진다.

$$
d \equiv e^{-1} \pmod{\varphi(N)}
$$

$$
m \equiv c^d \pmod N
$$

즉,

```python
d = pow(e, -1, phi)
m = pow(c, d, N)
```

를 수행해야 하는데 `pow()`를 사용할 수 없으므로 두 연산을 모두 직접 구현해야 한다.

이 두 알고리즘이다. 

- Modular Inverse (Extended Euclidean Algorithm)
- Modular Exponentiation (Square-and-Multiply)

긴 코드는 이전 문제와 동일하게 괄호를 열어 둔 상태에서 `:=`와 `,`를 이용하여 하나의 리스트 표현식 안에서 실행한다.

```python
[
a:=1,
b:=2,
c:=3
]
```

### **Modular Inverse**

개인키는 Extended Euclidean Algorithm으로 계산한다.

$$
d \equiv e^{-1}\pmod{\varphi(N)}  
$$

원래 알고리즘은 다음과 같다.

```python
while u > 0:
    q = v // u
    v, u = u, v - q * u
    s, w = w, s - q * w
```

하지만 `while`은 5글자이므로 사용할 수 없다.

대신 반복문의 본문을 충분한 횟수(50번)만큼 그대로 나열했다.

Extended Euclid 알고리즘은 입력이

$$
(\varphi(N),65537)  
$$

으로 시작하므로 첫 번째 반복 이후 작은 피연산자는 65537 이하가 되고, 실제 반복 횟수는 최대 약 24회 정도였다. 따라서 같은 코드를 50번 반복해 두면 항상 알고리즘이 종료된다.

다만 실제 알고리즘은 중간에 끝나더라도, 작성한 코드는 끝까지 모두 실행된다. 따라서 종료 이후의 반복이 뭔가 예외를 발생시키지 않도록 두 가지 처리가 필요하다.

1. **`ZeroDivisionError` 방지 

```python
u // (v or 1)
```

`v==0`이면 1로 대체하여 `ZeroDivisionError`를 막는다.

2. **종료 이후 상태 고정**

```python
b := v > 0
```

을 플래그로 사용한다.

`v==0`이 되면 `b=0`이 되어 이후 갱신식

$$
x \leftarrow x + b(\cdots)  
$$

은 모두

$$
x \leftarrow x  
$$

가 되므로 상태가 그대로 유지된다.

`and`는 3글자이므로 사용할 수 없어 비교 연산 결과(`True`=1, `False`=0)를 곱셈에 이용했다.

### **Modular Exponentiation**

복호화는 Square-and-Multiply를 사용한다.

원래 알고리즘은

```python
r = 1

while d:
    if d & 1:
        r = (r * c) % N
    c = (c * c) % N
    d >>= 1
```

이다.

역시 `while`과 `if`를 사용할 수 없으므로 2048비트 RSA에 맞춰 2048회 언롤했다.

분기는 리스트 인덱싱을 이용했다.

```python
r = [r, r*c % N][d & 1]
```

`d&1`이 0이면 기존 값을 유지하고, 1이면 곱셈 결과를 선택한다.

최종적으로 약 4만줄 이상의 Python 코드가 생성되고, 이를 모두 토큰 단위로 2바이트씩 분할해서 REPL에 전송하면 된다. 

### **Solve**

최종 페이로드의 구조는 다음과 같다.

```python
[q:=N//p,t:=(p-1)*(q-1),e:=2**16+1,u:=t,v:=e,s:=0,w:=1]

[k:=u//(v or 1),b:=v>0,h:=v,v:=v+b*(u-k*v-v),u:=u+b*(h-u),l:=w,w:=w+b*(s-k*w-w),s:=s+b*(l-s)]   # ×50

[d:=s%t,r:=1]

[r:=[r,r*c%N][d&1],c:=c*c%N,d:=d>>1]   # ×2048

X(r)
```