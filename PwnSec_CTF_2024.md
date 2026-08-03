# mobile/Snake

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/PwnSec/2024/mobile

### Challenge

`com.pwnsec.snake` apk가 주어졌다. 플래그는 네이티브 라이브러리인 `libsnake.so`에 내장된 암호문을 복호화해야 확인할 수 있다. 

실제 복호화는`BigBoss` 클래스의 JNI 메서드에서 수행된다. 

```c
__int64 __fastcall Java_com_pwnsec_snake_BigBoss_stringFromJNI(__int64 *a1, __int64 a2, __int64 a3)
{
  ...
  pthread_create(&newthread, 0, (void *(*)(void *))sub_66B08, 0);
  ++dword_E2260;
  if ( ptrace(PTRACE_TRACEME, 0, 0, 0) == -1 )
    exit(1);
  ...
  v9 = (const char *)(*(__int64 (__fastcall **)(__int64 *, __int64, _QWORD))(*a1 + 1352))(a1, a3, 0);
  ...
  v16 = (_OWORD *)operator new(0x38u);
  *v16 = xmmword_47471;                      // [1]
  v16[1] = xmmword_47481;
  v16[2] = xmmword_47491;
  *((_QWORD *)v16 + 6) = 0x4A0DDDB0D122FE69LL;
  Z(v22, s);                                 // [2]
  bytes_to_hex(v20, v22);
  ...
}
```

[1]에서 56바이트의 암호문을 스택에 구성하고, [2]의 `Z()`가 인자로 받은 문자열을 키로 사용해 복호화한다. `Z()`는 RC4를 변형한 알고리즘으로, S와 K 배열을 2바이트 단위로 초기화하고 KSA도 2바이트씩 처리한다.

이때 복호화 키는 `Snaaaaaaaaaaaaaake`이며, 이 문자열을 `BigBoss` 생성자에 전달하면 네이티브 복호화 루틴이 실행된다. 

문제는 정상적인 앱 실행 경로로는 이 생성자까지 도달하기 어렵다는 점이다. `MainActivity`는 루팅된 환경을 탐지하면 `finish()`를 호출해 종료하고, 네이티브 라이브러리는 별도의 스레드에서 Frida 탐지를 한다.

```c
__int64 sub_66B08()
{
  ...
  v0 = opendir("/proc");                                    // cmdline 에서 frida 문자열 탐색
  ...
  v7 = fopen("/proc/self/maps", "r");                       // 메모리 맵에서 frida 탐색
  ...
  v9 = fopen("/proc/net/tcp", "r");
  ...
      if ( strstr(filename, "0100007F:69A2") || strstr(filename, "0100007F:69A3") )
  ...
  v10 = fopen("/proc/net/tcp6", "r");
  ...
      if ( strstr(filename, "0000000000000000000000000100007F:69B2") )
  ...
LABEL_49:
  raise(6);
  _exit(0);
}
```

탐지 스레드는 `/proc`의 프로세스 정보와 `/proc/self/maps`를 검사하고, `/proc/net/tcp`와 `/proc/net/tcp6`에서 Frida 기본 포트에 해당하는 값을 탐색한다. 탐지 조건을 만족하면 `raise(6)`을 호출해 프로세스를 즉시 종료한다.

또한 JNI 함수 내부에는 `ptrace(PTRACE_TRACEME)` 호출도 존재한다. 이미 디버거가 붙어 있는 경우 이 호출이 실패하므로, 일반적인 디버깅 환경에서도 프로세스가 종료된다.

한편 앱은 외부 저장소의 YAML 파일을 읽어 SnakeYAML로 역직렬화한다.

```java
File file = new File(new File(Environment.getExternalStorageDirectory(), "snake"), "Skull_Face.yml");
```

```java
e eVar = new e(0);
Object f2 = eVar.f(fileInputStream);
Log.d("Skull Face data: ", f2.toString());
eVar.c(f2);
```

`Environment.getExternalStorageDirectory()`가 반환하는 경로는 환경에 따라 다르지만, 일반적으로 `/storage/emulated/0` 또는 `/sdcard`에 대응한다. 실제로 사용되는 경로는 파일이 존재하지 않을 때 출력되는 오류 메시지를 통해 확인할 수 있다.

![image.png](images/PwnSec_CTF_2024_1.png)

SnakeYAML 2.0 미만에서는 `!!클래스명 [인자]` 형식의 글로벌 태그를 사용해 클래스패스에 존재하는 임의의 클래스를 생성할 수 있다. 

CVE-2022-1471은 이러한 안전하지 않은 역직렬화 문제이며, SnakeYAML 2.0부터 글로벌 태그가 기본적으로 제한되도록 변경되었다.

이 문제에서는 공격자가 제어할 수 있는 외부 저장소의 YAML 파일을 역직렬화하므로, YAML 태그를 이용해 다음 생성자 호출을 유도할 수 있다.

```java
new BigBoss("Snaaaaaaaaaaaaaake");
```

결과적으로 플래그를 얻는 방법은 크게 두 가지로 나뉜다. 첫 번째는 앱을 실행하지 않고 네이티브 암호화 로직을 재구현해 암호문을 정적으로 복호화하는 것이다. 두 번째는 앱의 실행 경로 또는 탐지 로직을 우회해 실제 `BigBoss` 생성자를 호출하는 것이다.

### Solve-1(Static)

가장 단순한 방식이다. IDA에서 암호문 상수를 그대로 뽑아 `Z()`를 파이썬으로 재구현한다.

`xmmword` 세 개는 리틀 엔디안이라 바이트 순서를 뒤집어야 하고, 마지막 8바이트는 이미 바이트 단위로 나열되어 있으므로 그대로 쓰면 된다. 

```python
def modified_rc4_decrypt(key, data):
    S = bytearray(256)
    K = bytearray(256)

    for i in range(0, 256, 2):
        S[i] = i
        K[i] = key[i % len(key)]
        S[i+1] = i+1
        K[i+1] = key[(i+1) % len(key)]

    j = 0
    for i in range(1, 257, 2):
        temp = S[i-1]
        j = (j + temp + K[i-1]) & 0xFF
        S[i-1], S[j] = S[j], temp

        temp = S[i]
        j = (j + temp + K[i]) & 0xFF
        S[i], S[j] = S[j], temp

    i = 0
    j = 0
    result = bytearray(len(data))

    for k in range(len(data)):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        t = (S[i] + S[j]) & 0xFF
        result[k] = data[k] ^ S[t]

    return result

def reverse_bytes(hex_str):
    bytes_list = [hex_str[i:i+2] for i in range(0, len(hex_str), 2)]
    return ''.join(bytes_list[::-1])

xmm1 = "713D2E6BBEFE14EDD61C63E46CAF90FC"
xmm2 = "8EFF3B2A59707B897F7ED1AB899E5810"
xmm3 = "84E32734438D3F5249FAF60E043C7C0C"
xmm4 = "69FE22D1B0DD0D4A"

encrypted_hex = reverse_bytes(xmm1) + reverse_bytes(xmm2) + reverse_bytes(xmm3) + xmm4
encrypted_data = bytes.fromhex(encrypted_hex)

key = b"Snaaaaaaaaaaaaaake"

decrypted = modified_rc4_decrypt(key, encrypted_data)
print(decrypted.decode('utf-8', errors='ignore'))
```

### Solve-2(YAML 역직렬화)

앱을 실제로 실행시켜 플래그를 받는 경로이다. 외부 저장소에 다음 내용의 파일을 만들어 둔다.

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

```
adb push Skull_Face.yml /sdcard/snake/Skull_Face.yml
```

문자열만 저장하면 파서는 이를 평범한 문자열로 읽고 넘어간다. `!!` 태그를 붙여야 SnakeYAML이 해당 클래스를 찾아 인스턴스를 만들고, 생성자 인자로 `Snaaaaaaaaaaaaaake`를 넘긴다. 그 결과가 다음 자바 코드와 같아진다.

```java
new BigBoss("Snaaaaaaaaaaaaaake");
```

이 생성자 호출이 네이티브 복호화 함수를 트리거한다.

### Solve-3(Intent 호출)

MainActivity는 인텐트 엑스트라 `SNAKE`의 값이 `BigBoss`일 때 해당 경로를 탄다. adb로 직접 액티비티를 띄우면 된다.

```
adb shell am start -n com.pwnsec.snake/.MainActivity --es "SNAKE" "BigBoss"
```

별도의 앱을 만들어 인텐트를 보내도 동일하다.

```java
Intent intent = new Intent();
intent.setComponent(new ComponentName(
    "com.pwnsec.snake",
    "com.pwnsec.snake.MainActivity"
));
intent.putExtra("SNAKE", "BigBoss");
startActivity(intent);
```


![image.png](images/PwnSec_CTF_2024_2.png)

### Solve-4(Frida 우회)

Frida로 붙으려면 앞서 분석한 네이티브 탐지와 자바 측 루팅 탐지를 모두 우회해야 한다.

이를 위해 Frida 스크립트를 작성했다: [bypass.js](PwnSec_CTF_2024_bypass.js)

우선 네이티브 쪽은 탐지에 사용되는 파일 접근과 함수 호출을 차단했다. `fopen`은 `/proc/self/maps`, `/proc/net/tcp*`, `/proc/<pid>/cmdline`에 대해 `NULL`을 반환하고, `opendir`은 `/proc` 접근만 막는다. `strstr`은 `frida` 및 탐지 포트 문자열을 숨기고, `ptrace(PTRACE_TRACEME)`는 성공한 거처럼 0을 반환시켯다. 

또 `exit`, `_exit`, `abort`, `raise`를 필요한 조건에서만 차단한다. 탐지 스레드는 `pthread_create()`를 후킹하되, 모든 스레드를 막지 않고 시작 주소가 `libsnake.so`의 탐지 함수 범위에 포함될 때만 생성을 실패킨다 

```javascript
setImmediate(function() {
    var libsnakeBase = null;
    var libsnakeSize = null;

    ["exit", "_exit", "abort", "quick_exit"].forEach(function(funcName) {
        var func = Module.findExportByName("libc.so", funcName);
        if (func) {
            Interceptor.attach(func, {
                onEnter: function(args) {
                    this.shouldBlock = args[0].toInt32() === 1;
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) retval.replace(0);
                }
            });
        }
    });

    ...

    var fopen = Module.findExportByName("libc.so", "fopen");
    Interceptor.attach(fopen, {
        onEnter: function(args) {
            var path = Memory.readCString(args[0]);
            this.shouldBlock = path && (
                path === "/proc/self/maps" ||
                path === "/proc/net/tcp" ||
                path === "/proc/net/tcp6" ||
                path.match(/\/proc\/\d+\/cmdline$/)
            );
        },
        onLeave: function(retval) {
            if (this.shouldBlock) retval.replace(ptr(0));
        }
    });

    ...

    var pthread_create = Module.findExportByName("libc.so", "pthread_create");
    Interceptor.attach(pthread_create, {
        onEnter: function(args) {
            var start_routine = args[2];
            this.shouldBlock = false;
            if (libsnakeBase && libsnakeSize &&
                start_routine.compare(libsnakeBase) >= 0 &&
                start_routine.compare(libsnakeBase.add(libsnakeSize)) < 0) {
                var offset = start_routine.sub(libsnakeBase).toInt32();
                this.shouldBlock = offset >= 0x66000 && offset <= 0x67000;
            }
        },
        onLeave: function(retval) {
            if (this.shouldBlock) retval.replace(-1);
        }
    });

    ...
});
```

자바 쪽은 MainActivity의 루팅 탐지 메서드 반환값을 전부 false로 바꾸고, `File.exists()`가 su 경로에 대해 false를 반환하게 한다. `System.exit()`과 `Activity.finish()`도 막아서 앱이 죽지 않게 어쩌구 한다. 

```javascript
Java.perform(function() {
    var MainActivity = Java.use("com.pwnsec.snake.MainActivity");
    MainActivity.isDeviceRooted.implementation = function(context) { return false; };
    MainActivity.checkForDangerousBinaries.implementation = function() { return false; };
    MainActivity.checkForRootManagementApps.implementation = function(context) { return false; };
    MainActivity.checkForWritableSystem.implementation = function() { return false; };
    MainActivity.checkForRootShell.implementation = function() { return false; };

    ...

    var Activity = Java.use("android.app.Activity");
    Activity.finish.implementation = function() {};

    var System = Java.use("java.lang.System");
    System.exit.implementation = function(status) {};

    ...

    setTimeout(function() {
        var BigBoss = Java.use('com.pwnsec.snake.BigBoss');
        var instance = BigBoss.$new('Snaaaaaaaaaaaaaake');
    }, 3000);
});
```

탐지 우회 후에는 Java 레이어에서 직접 `new BigBoss("Snaaaaaaaaaaaaaake");` 객체를 생성할 수 있다. 
### Solve-5(smali 패치)

Frida를 쓰지 않고 앱 자체를 고치는 경로이다. MainActivity의 입력 검사 로직을 지우고, 어떤 입력이 들어와도 정해진 키로 `BigBoss`를 생성하도록 바꾼다.

```smali
const-string v0, "Snaaaaaaaaaaaaaake"
new-instance v2, Lcom/pwnsec/snake/BigBoss;
invoke-direct {v2, v0}, Lcom/pwnsec/snake/BigBoss;-><init>(Ljava/lang/String;)V
```

디컴파일러에서 바이너리를 패치했다면 Apply patches to input file을 반드시 수행해야 한다.

![image.png](images/PwnSec_CTF_2024_3.png)

![image.png](images/PwnSec_CTF_2024_4.png)

리패키징과 서명은 다음 순서로 한다.

```
apktool b snake -o hooked.apk
keytool -genkey -v -keystore my-release-key.keystore -alias alias_name -keyalg RSA -keysize 2048 -validity 10000
apksigner sign --ks my-release-key.keystore --ks-key-alias alias_name hooked.apk
apksigner verify -v hooked.apk
zipalign -p -f -v 4 hooked.apk fin.apk
```

정렬 문제로 패치가 반영되지 않는 경우가 있는데, jarsigner 대신 apksigner로 서명하고 에뮬레이터에서 기존 앱을 삭제한 뒤 재설치하면 해결된다.

### Reference 

- https://www.veracode.com/blog/resolving-cve-2022-1471-snakeyaml-20-release-0/
- https://www.kayssel.com/post/android-10/
- https://codeshare.frida.re/@fdciabdul/frida-multiple-bypass/
