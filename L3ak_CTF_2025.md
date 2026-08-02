https://github.com/sajjadium/ctf-archives/tree/main/ctfs/L3akCTF/2025/mobile

# mobile/APKalypse

### Challenge

앱은 네이티브 라이브러리를 올리고, `onCreate` 에서 루팅을 탐지하면 그대로 종료한다.

```java
System.loadLibrary("storeftw");
```

```java
if (RootDetection.isDeviceRooted(this)) {
    Toast.makeText(this, "Root access detected, some features may be disabled.", 0).show();
    finish();
} else {
```

실제 플래그를 만드는 건 `storeftw` JNI 함수다. 네이티브 라이브러리는 ABI 별로 빌드가 따로 들어 있어 `getprop ro.product.cpu.abi` 로 실제 실행 환경에서 어느 쪽이 도는지 먼저 확인해야 한다.

JNI 함수의 주요 동작은 다음과 같다. 

libstoreftw.so, Java_ctf_l3akctf_filestorage_MainActivity_storeftw:

```c
  if ( pthread_create((pthread_t *)&qword_DE6B0, 0, (void *(*)(void *))&sub_63BB0, 0) )   // [1]
  {
    ...
  }
  else
  {
    pthread_detach(qword_DE6B0);
    dword_DE6B8 = 1;
  }

  v4 = (const char *)sub_64C8C();                                                          // [2]
  ...
      v14 = (int8x16_t)xmmword_42D70;
      v41 = xmmword_42D70;
      if ( (v12 & 0x8000000000000000LL) == 0 )
      {
        v15 = 31;
        while ( 1 )                                                                        // [3]
        {
          v16 = v15-- & 0xF;
          ...
        }
      }
  ...
      v26 = std::string::append((int)v35, "/flag.txt");                                     // [4]
  ...
      v32 = fopen(v31, "w");
      if ( v32 )
      {
        v33 = v32;
        v34 = __strlen_chk((const char *)v13, 0xFFFFFFFFFFFFFFFFLL);
        if ( v34 >= 6 )
        {
          fwrite("L3AK{", 1u, 5u, v33);
          fwrite((const void *)(v13 + 5), 1u, v34 - 5, v33);
        }
        fclose(v33);
      }
      unlink(v31);                                                                          // [5]
```

[1]에서 별도 스레드로 Frida 탐지를 띄운다. [2]의 `sub_64C8C` 은 루팅 탐지 결과에 따라 서로 다른 문자열을 반환한다. 

libstoreftw.so, sub_64C8C:

```c
  if ( (byte_DE6E0 & 1) != 0 )      // 루팅 탐지 플래그
    return (_BYTE *)qword_DE6F0;
  else
    return algn_DE6E1;
```


검증을 통과하면 [4]에서 `getFilesDir()` 아래에 `flag.txt` 경로를 만들고, `L3AK{` 를 쓴 뒤 나머지를 이어 쓴다. 

여기서 문제는 [5]에서 파일을 쓰자마자 `unlink` 로 지워 버린다는 것이다. 정상 실행으로는 파일이 남지 않는다.

추가로 arm64 빌드 버전에서는 [3]의 복호화 루프가 종료 조건 없이 `while (1)` 로 돌아 ANR이 떳다..

```text
07-12 19:15:50.298  1742  2038 I WindowManager: ANR in Window{58c29e9 u0 ctf.l3akctf.filestorage/ctf.l3akctf.filestorage.MainActivity}. Reason:58c29e9 ctf.l3akctf.filestorage/ctf.l3akctf.filestorage.MainActivity (server) is not responding. Waited 5000ms for MotionEvent
```

어쨌든 우회해야하는 요소는 루팅 탐지, Frida 탐지 스레드, 그리고 파일을 지워 버리는 `unlink`, 이 3가지이다. 

### Solve

Java 측 루팅 탐지는 smali에서 반환값을 항상 0으로 바꾸는 식으로 패치해서 우회했다. 

```smali
const/4 v2, 0x0
```

네이티브 라이브러리에서는 `pthread_create` 를 무시하고 `unlink()` 호출을 nop으로 패치했다.

patch.py:

```python
import idc

# pthread_create 무력화
patch_bytes = b"\x31\xC0\x90\x90\x90"
for i, byte_val in enumerate(patch_bytes):
    idc.patch_byte(0x61F4F + i, byte_val)

# unlink 제거
size = idc.get_item_size(0x62532)
for i in range(size):
    idc.patch_byte(0x62532 + i, 0x90)
```

참고로 `idc.patch_byte` 는 한 번에 한 바이트만 바꾸므로 루프를 돌려야 한다. 여러 바이트를 한 번에 쓰려면 `ida_bytes.patch_bytes` 를 쓰면 된다.

패치된 APK를 실행하면 `getFilesDir()/flag.txt` 가 지워지지 않고 남는다.

파일 삭제 자체를 패치하지 않고, 생성 직후 하드 링크를 만드는 방법도 가능하다. 

```bash
inotifywait -m /data/data/ctf.l3akctf.filestorage/files/ &
ln /data/data/ctf.l3akctf.filestorage/files/flag.txt /data/local/tmp/stolen_flag.txt
```

`fwrite` 직후 `unlink` 전에 하드링크를 걸어 두면 원본이 지워져도 내용이 남는다.

---

# mobile/Androbro

### Challenge

앱의 Java 코드는 대부분 JNI 메서드를 호출하는 역할만 한다.

```java
public class Server extends BroadcastReceiver {
    public native void m58gg(Context context, Intent intent);

    static {
        System.loadLibrary("ragnar");
    }

    public void onReceive(Context context, Intent intent) {
        m58gg(context, intent);
    }
}
```

입력 검증 역시 네이티브 메서드에서 수행된다.

```java
public native boolean m59d(String str);

void m276lambda$onViewCreated$0$comdefensysandrobroTheChecker(EditText editTextInput, View v) {
    String inputText = editTextInput.getText().toString();
    boolean isValid = m59d(inputText);
    String message = isValid ? "valid input" : "invalid input";
    ...
}
```

`MainActivity` 는 `onCreate` 에서 `m57z(this)` 를, `onDestroy` 에서 `m56e()` 를 부른다. 

실제 플래그 검증 로직은 APK 안에 바로 있지 않고, `assets/E/M/O/H/G/CMVASFLW.EXE` 라는 암호화된 파일에 들어 있다.

`Server` 는 `THE_UNLOCKER` 브로드캐스트를 받아 `key` 엑스트라로 넘어온 문자열을 복호화 키로 쓴다. 

네이티브 라이브러리에서 확인한 키는 다음과 같다. 

```
6a209693a9acaf10dcd2e425bab62a5e48698b7fc3
```

암호화 방식은 이 문자열을 그대로 바이트로 써서 반복 XOR하는 것이다. 

### Solve

먼저 asset을 복호화해 원래 DEX를 복원한다.

```python
KEY = b"6a209693a9acaf10dcd2e425bab62a5e48698b7fc3"

encrypted = open("CMVASFLW.EXE", "rb").read()
decrypted = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(encrypted))

assert decrypted[:4] == b"dex\n"
open("decrypted.dex", "wb").write(decrypted)
```

복원된 DEX를 `jadx`로 열면 `FlagChecker` 클래스를 확인할 수 있다. 플래그는 AES-CBC로 암호화되어 있으며, 키와 IV도 함께 하드코딩되어 있다.

decrypted.dex, FlagChecker:

```java
private static final String BASE64_ENCRYPTED_FLAG = "LbkzN+Zr+k6klBtEh0jWnGX6zjTPXXTCztliM8++ENqdkWdyT5nkPn3yQ2YCXh9oBpvd9ab7AKS2JJ2i5YBj+Q==";
private static final String BASE64_IV = "Z4drGE7JIeRhwjFxxw4kcA==";
private static final String BASE64_KEY = "QZrwuDw4+lFrKFRvznVl3A==";

private static String decryptFlag() {
    byte[] decode = Base64.decode(BASE64_KEY, 0);
    byte[] decode2 = Base64.decode(BASE64_IV, 0);
    byte[] decode3 = Base64.decode(BASE64_ENCRYPTED_FLAG, 0);
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(2, new SecretKeySpec(decode, "AES"), new IvParameterSpec(decode2));
    return new String(cipher.doFinal(decode3), StandardCharsets.UTF_8);
}
```

`checkFlag` 는 이 복호화 결과와 입력을 비교할 뿐이므로, 앱을 돌릴 것 없이 그대로 복호화하면 된다.

```python
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = base64.b64decode("QZrwuDw4+lFrKFRvznVl3A==")
IV = base64.b64decode("Z4drGE7JIeRhwjFxxw4kcA==")
CIPHERTEXT = base64.b64decode(
    "LbkzN+Zr+k6klBtEh0jWnGX6zjTPXXTCztliM8++ENqdkWdyT5nkPn3yQ2YCXh9oBpvd9ab7AKS2JJ2i5YBj+Q=="
)

decryptor = Cipher(algorithms.AES(KEY), modes.CBC(IV)).decryptor()
padded = decryptor.update(CIPHERTEXT) + decryptor.finalize()

print(padded[:-padded[-1]].decode())
```

키를 브로드캐스트로 직접 넘겨 앱이 스스로 풀게 만들 수도 있다.

```bash
adb shell am broadcast \
  -n com.defensys.androbro/.Server \
  -a "THE_UNLOCKER" \
  --es key "6a209693a9acaf10dcd2e425bab62a5e48698b7fc3"
```

이 경로로 갈 때는 에뮬레이터와 루팅 탐지를 추가로 우회해야한다. 

```javascript
Java.perform(() => {
    const Main = Java.use('com.defensys.androbro.MainActivity');
    Main.isEmulator.implementation = () => false;
    Main.isRooted.implementation = () => false;
});
```

---

# mobile/PricelessL3ak

