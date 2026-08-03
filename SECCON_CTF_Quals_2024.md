# rev/packed

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/SECCON/2024/Quals/rev/packed

### Challenge

> Packer is one of the most common technique malwares are using

문제 파일은 UPX로 패킹된 바이너리다. 실행하면 `FLAG: ` 를 출력하고 입력을 받는다.

먼저 `upx -d` 로 언패킹을 시도했다. 언패킹 자체는 성공하지만 나온 바이너리에는 검증 로직이 없고 무조건 `Wrong` 만 출력한다. UPX stub이 손을 타서, 실제 검증 코드는 언패킹 과정에서만 메모리에 복원되도록 숨겨져 있다.

`strace` 로 실행 중 복원이 일어나는지 확인한다.

```
strace -f ./a.out

execve("./a.out", ["./a.out"], 0x7ffdd3102988 /* 40 vars */) = 0
open("/proc/self/exe", O_RDONLY)        = 3
mmap(NULL, 325411, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7182fd512000
mmap(0x7182fd512000, 325013, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED, 3, 0) = 0x7182fd512000
mprotect(0x7182fd560000, 5923, PROT_READ|PROT_EXEC) = 0
write(1, "FLAG: ", 6FLAG: )                   = 6
read(0,
```

`PROT_READ|PROT_WRITE` 로 매핑한 영역을 `mprotect` 로 `PROT_READ|PROT_EXEC` 로 바꾸고 있다. 이 시점 이후의 메모리에는 정적으로는 보이지 않던 코드가 올라와 있다.

따라서 패킹된 상태 그대로 gdb에서 실행하며 복원된 코드를 읽는 편이 빠르다.

### Solve

복원이 끝난 시점을 잡아야 하므로 첫 번째 `write` 시스템콜, 즉 `FLAG: ` 를 출력하는 지점에 정지시킨다.

```
gdb -q ./a.out

catch syscall write
run < input.txt
x/100i $rip-0x30
```

`$rip` 근처를 디스어셈블하면 입력 길이를 검사하는 코드가 보인다.

```
0x44ee19:	xor    edi,edi
0x44ee1b:	xor    eax,eax
0x44ee1d:	syscall
0x44ee1f:	cmp    eax,0x31   // [1]
0x44ee22:	jne    0x44eec3
```

[1]에서 `read` 의 반환값을 0x31과 비교한다. 입력이 49바이트여야 검증 로직으로 들어가므로 길이를 맞춘 테스트 입력을 만들어밧다. 

```
python3 -c 'import sys; sys.stdout.write("SECCON{" + "A"*41 + "}")' > input.txt
```

검증은 입력을 키와 XOR한 뒤 하드코딩된 배열과 비교하는 방식이다. 두 배열 모두 복원된 메모리에만 존재하므로 gdb에서 직접 읽어야 한다.  

XOR 키는 `0x44ee2c`에서 `rsi`가 가리킨다.

```
delete
break *0x44ee2c
continue
x/49bx $rsi
```

비교 대상 배열은 `pop rsi` 직후인 `0x44ee78`에서 확인할 수 있다.

```
delete
break *0x44ee78
continue
x/49bx $rsi
```

실제 비교는 0x44ee72 부근의 루프에서 49바이트를 한 바이트씩 검사하는 식으로 된다

```
mov ecx, 0x31
lods al, [rsi]
cmp  [rdi], al
setne al
or   dl, al
```

단순 XOR이므로 뽑아낸 두 배열을 다시 XOR하면 원래 입력, 즉 플래그가 그대로 복원된다.

```python
key = [
    0xe8, 0x4a, 0x00, 0x00, 0x00, 0x83, 0xf9, 0x49,
    0x75, 0x44, 0x53, 0x57, 0x48, 0x8d, 0x4c, 0x37,
    0xfd, 0x5e, 0x56, 0x5b, 0xeb, 0x2f, 0x48, 0x39,
    0xce, 0x73, 0x32, 0x56, 0x5e, 0xac, 0x3c, 0x80,
    0x72, 0x0a, 0x3c, 0x8f, 0x77, 0x06, 0x80, 0x7e,
    0xfe, 0x0f, 0x74, 0x06, 0x2c, 0xe8, 0x3c, 0x01,
    0x77,
]
data = [
    0xbb, 0x0f, 0x43, 0x43, 0x4f, 0xcd, 0x82, 0x1c,
    0x25, 0x1c, 0x0c, 0x24, 0x7f, 0xf8, 0x2e, 0x68,
    0xcc, 0x2d, 0x09, 0x3a, 0xb4, 0x48, 0x78, 0x56,
    0xaa, 0x2c, 0x42, 0x3a, 0x6a, 0xcf, 0x0f, 0xdf,
    0x14, 0x3a, 0x4e, 0xd0, 0x1f, 0x37, 0xe4, 0x17,
    0x90, 0x39, 0x2b, 0x65, 0x1c, 0x8c, 0x0f, 0x7c,
    0x7d,
]
print(bytes(a ^ b for a, b in zip(key, data)).decode())
```

---

# rev/F is for Flag
