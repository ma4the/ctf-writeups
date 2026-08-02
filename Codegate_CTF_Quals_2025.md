# rev/Protoss58

https://github.com/sajjadium/ctf-archives/tree/main/ctfs/Codegate/2025/Quals/rev/protoss_58

### Challenge

![](images/Codegate_CTF_Quals_2025_1.png)
![](images/Codegate_CTF_Quals_2025_2.png)

원격 gRPC 서버에 접속하는 Go 클라이언트 바이너리 한 개가 주어진다.

챌린지명인 protoss_58_* 접두사의 함수를 나열하면 아래와 같다. 

```
protoss_58
├── pkg
│   ├── api
│   │   └── v1
│   │       ├── init
│   │       ├── VerifyRequest
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   └── GetAuthData
│   │       ├── VerifyResponse
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetStatus
│   │       │   └── GetAccessLevel
│   │       ├── User
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetName
│   │       │   └── GetFlag
│   │       ├── auth.proto
│   │       │   ├── rawDescGZIP
│   │       │   ├── rawDescGZIP_func1
│   │       │   ├── init
│   │       │   └── file_init
│   │       ├── authServiceClient
│   │       │   └── Verify
│   │       ├── SecretTitle
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetAccessLevel
│   │       │   └── GetTitle
│   │       ├── SecretTitlesRequest
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   └── GetToken
│   │       ├── SecretTitlesResponse
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetStatus
│   │       │   └── GetSecretTitles
│   │       ├── SecretRequest
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetToken
│   │       │   └── GetSecretIdx
│   │       ├── SecretResponse
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetStatus
│   │       │   └── GetContent
│   │       ├── FlagRequest
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetToken
│   │       │   └── GetHidden
│   │       ├── FlagResponse
│   │       │   ├── Reset
│   │       │   ├── String
│   │       │   ├── ProtoMessage
│   │       │   ├── ProtoReflect
│   │       │   ├── Descriptor
│   │       │   ├── GetStatus
│   │       │   └── GetFlag
│   │       ├── secret.proto
│   │       │   ├── rawDescGZIP
│   │       │   ├── rawDescGZIP_func1
│   │       │   ├── init
│   │       │   └── file_init
│   │       └── secretServiceClient
│   │           ├── SecretTitles
│   │           └── Secret
│   └── utils
│       ├── EncodeBase58
│       ├── DecodeBase58
│       ├── ShuffleBase58Alphabet
│       └── ErrorLog
│           └── Println
└── internal
    └── auth
        ├── VerifyToken
        ├── GenerateAuthData
        └── VerifyFlag
```


먼저 서버와 통신하기 위해 gRPC 서비스의 인터페이스를 복원해야 한다.

https://grpc.io/docs/what-is-grpc/introduction/#working-with-protocol-buffers

공식 문서에 따르면 gRPC는 `.proto` 파일에 전송할 데이터를 `message`로 정의하고, `service` 안에 원격 호출 가능한 `rpc`와 request, response 타입을 선언한다. 

Go에서는 `protoc-gen-go`가 message와 descriptor를 담은 `.pb.go`를, `protoc-gen-go-grpc`가 client/server stub을 담은 `_grpc.pb.go`를 생성한다. 

```
//https://grpc.io/docs/languages/go/basics/

route_guide.proto
├── route_guide.pb.go
│   ├── Message 구조체
│   ├── ProtoReflect
│   └── file_*_route_guide_proto_rawDesc
└── route_guide_grpc.pb.go
    ├── RouteGuideClient
    ├── RouteGuideServer
    └── RPC stub
```

따라서 Go 클라이언트 바이너리에는 원본 `.proto`에서 파생된 message 타입, descriptor, client stub 등이 함께 남을 수 있다.

여기까지 알아보고, 

다음으로 각 메시지에 대응하는 Go 구조체를 복원하면 아래와 같다.

```go
type VerifyRequest struct {  
    state         protoimpl.MessageState  // 0x00  
    AuthData      string                  // 0x08  
    unknownFields protoimpl.UnknownFields // 0x18  
    sizeCache     protoimpl.SizeCache     // 0x30  
} // sizeof = 0x38  
  
type VerifyResponse struct {  
    state         protoimpl.MessageState  // 0x00  
    Status        int32                   // 0x08  
    AccessLevel   int32                   // 0x0C  
    unknownFields protoimpl.UnknownFields // 0x10  
    sizeCache     protoimpl.SizeCache     // 0x28  
} // sizeof = 0x30  
  
type User struct {  
    state         protoimpl.MessageState  // 0x00  
    Name          string                  // 0x08  
    Flag          int32                   // 0x18  
    unknownFields protoimpl.UnknownFields // 0x20  
    sizeCache     protoimpl.SizeCache     // 0x38  
} // sizeof = 0x40  
  
type SecretTitle struct {  
    state         protoimpl.MessageState  // 0x00  
    AccessLevel   int32                   // 0x08  
    Title         string                  // 0x10  
    unknownFields protoimpl.UnknownFields // 0x20  
    sizeCache     protoimpl.SizeCache     // 0x38  
} // sizeof = 0x40  
  
type SecretTitlesRequest struct {  
    state         protoimpl.MessageState  // 0x00  
    Token         string                  // 0x08  
    unknownFields protoimpl.UnknownFields // 0x18  
    sizeCache     protoimpl.SizeCache     // 0x30  
} // sizeof = 0x38  
  
type SecretTitlesResponse struct {  
    state         protoimpl.MessageState  // 0x00  
    Status        int32                   // 0x08  
    SecretTitles  []*SecretTitle          // 0x10  
    unknownFields protoimpl.UnknownFields // 0x28  
    sizeCache     protoimpl.SizeCache     // 0x40  
} // sizeof = 0x48  
  
type SecretRequest struct {  
    state         protoimpl.MessageState  // 0x00  
    Token         string                  // 0x08  
    SecretIdx     int32                   // 0x18  
    unknownFields protoimpl.UnknownFields // 0x20  
    sizeCache     protoimpl.SizeCache     // 0x38  
} // sizeof = 0x40  
  
type SecretResponse struct {  
    state         protoimpl.MessageState  // 0x00  
    Status        int32                   // 0x08  
    Content       string                  // 0x10  
    unknownFields protoimpl.UnknownFields // 0x20  
    sizeCache     protoimpl.SizeCache     // 0x38  
} // sizeof = 0x40  
  
type FlagRequest struct {  
    state         protoimpl.MessageState  // 0x00  
    Token         string                  // 0x08  
    Hidden        string                  // 0x18  
    unknownFields protoimpl.UnknownFields // 0x28  
    sizeCache     protoimpl.SizeCache     // 0x40  
} // sizeof = 0x48  
  
type FlagResponse struct {  
    state         protoimpl.MessageState  // 0x00  
    Status        int32                   // 0x08  
    Flag          string                  // 0x10  
    unknownFields protoimpl.UnknownFields // 0x20  
    sizeCache     protoimpl.SizeCache     // 0x38  
} // sizeof = 0x40
```

각 타입에 `ProtoMessage`, `ProtoReflect` 메서드가 있고 내부에 `protoimpl.MessageState`, `UnknownFields`, `SizeCache`가 포함된 것으로 보아 `protoc-gen-go`가 생성한 Protobuf message임을 알 수 있다.

```Go
func (*VerifyResponse) ProtoMessage() {}

func (x *VerifyResponse) ProtoReflect() protoreflect.Message {
    ...
}
```

다만 구조체에서 알 수 있는 것은 필드의 Go 이름과 타입뿐이다. Protobuf는 구조체의 메모리를 그대로 직렬화하지 않고, `.proto`에 정의된 field number와 wire type으로 각 필드의 tag를 만든다.

```
tag = (field_number << 3) | wire_type
```

따라서 같은 `string` 필드라도 field number가 1이면 tag는 `0x0A`, 5이면 `0x2A`가 된다. 구조체의 메모리 배치만으로는 `status = 1`, `access_level = 2`와 같은 정확한 field number를 복원할 수 없다.

package, service, method 이름은 gRPC client stub에서 확인할 수 있다. 예를 들어 `authServiceClient.Verify`는 `ClientConn.Invoke`에 다음 경로를 전달한다.

```
/auth.AuthService/Verify
```

gRPC의 RPC 경로는 `/package.Service/Method` 형식이므로 다음과 같이 해석할 수 있다.

```
package = auth
service = AuthService
method  = Verify
```

같은 방식으로 `SecretTitles`, `Secret`의 경로도 확인할 수 있다. 그러나 stub만으로는 정확한 field number나 클라이언트가 호출하지 않는 RPC까지 복원할 수 없다.

### FileDescriptorProto 추출

정확한 schema를 복원하려면 바이너리에 포함된 descriptor를 확인해야 한다.

Protocol Buffers는 `.proto` 파일의 schema 자체도 Protobuf message로 표현한다. 

실제 [descriptor.proto](https://github.com/protocolbuffers/protobuf/blob/main/src/google/protobuf/descriptor.proto)의 FileDescriptorProto 정의는 파일명과 package뿐 아니라 message와 service descriptor를 필드로 가진다.

```
message FileDescriptorProto {
  optional string name = 1;
  optional string package = 2;
  repeated DescriptorProto message_type = 4;
  repeated ServiceDescriptorProto service = 6;
}
```

각 message descriptor에는 field의 이름, 번호, 타입이 들어가고, service descriptor에는 method의 이름과 입출력 message 타입이 들어간다. 따라서 `FileDescriptorProto`를 얻으면 통신에 필요한 schema를 복원할 수 있다.

`protoc-gen-go`가 생성한 `.pb.go`에는 이 descriptor의 wire-format 바이트열이 `file_*_rawDesc` 형태로 포함된다. 생성 코드의 초기화 부분은 대략 다음과 같이 `rawDesc`를 `protoimpl.TypeBuilder`의 `RawDescriptor`로 전달해 `protoreflect.FileDescriptor`를 구성한다.

```
var file_auth_proto_rawDesc = []byte{
    ...
}

out := protoimpl.TypeBuilder{
    File: protoimpl.DescBuilder{
        RawDescriptor: file_auth_proto_rawDesc,
        ...
    },
    ...
}.Build()
```

즉 `rawDesc`는 단순한 문자열 테이블이 아니라 런타임 Reflection과 message 정보 구성을 위해 실제로 사용되는 schema descriptor다. (참고: https://protobuf.dev/reference/go/go-generated/)

이 바이너리에는 이 두 descriptor가 심볼로 남아 있다.

```
protoss_58/pkg/api/v1.file_auth_proto_rawDesc
protoss_58/pkg/api/v1.file_secret_proto_rawDesc
```

즉 `protoc-gen-go`가 생성한 `auth.pb.go`, `secret.pb.go`의 descriptor가 그대로 링크되어 있다. 

이 바이너리는 심볼이 남아 있으므로 `rawDesc`, `auth.proto`, `secret.proto` 등의 string 검색만으로도 배열을 빠르게 찾을 수 있다! 

이후 `protoss_58/pkg/api/v1.init`에서 두 배열의 주소와 길이를 확인했다.

```
lea     rsi, unk_A39708
mov     ecx, 110h
call    runtime_slicebytetostring
; file_auth_proto_rawDesc

lea     rsi, unk_A3B710
mov     ecx, 2D0h
call    runtime_slicebytetostring
; file_secret_proto_rawDesc
```

첫 배열은 `0A 0A "auth.proto"`로 시작하고, 두 번째 배열은 `0A 0C "secret.proto"`로 시작한다.

`FileDescriptorProto.name`은 field 1의 string이다. string은 wire type 2이므로 tag는 `(1 << 3) | 2 = 0x0A`이고, 다음 바이트는 문자열 길이다. `auth.proto`는 10바이트이므로 `0A`, `secret.proto`는 12바이트이므로 `0C`가 이어진다.

```
0A 0A "auth.proto"
│  │
│  └─ length = 10
└──── field 1, wire type LEN
```

이런 패턴과 `rawDesc` 심볼, 초기화 코드의 참조를 함께 보면 해당 배열이 `FileDescriptorProto`의 wire-format encoding임을 판단할 수 있다.

여기서 `0x0A`가 field 1의 `LEN` tag가 되는 계산과 뒤따르는 길이 prefix는 [Length-Delimited Records](https://protobuf.dev/programming-guides/encoding/#length-delimited)의 형식과 일치한다.

IDA Python으로 해당 범위를 그대로 덤프했다.

```python
import ida_bytes

auth_desc = ida_bytes.get_bytes(0xA39708, 0x110)
secret_desc = ida_bytes.get_bytes(0xA3B710, 0x2D0)

open("auth.desc", "wb").write(auth_desc)
open("secret.desc", "wb").write(secret_desc)
```

덤프한 파일은 Python Protobuf의 `descriptor_pb2.FileDescriptorProto` 로 바로 파싱된다.

```python
from pathlib import Path
from google.protobuf import descriptor_pb2, text_format

for path in ("auth.desc", "secret.desc"):
    desc = descriptor_pb2.FileDescriptorProto()
    desc.ParseFromString(Path(path).read_bytes())
    print(text_format.MessageToString(desc))
```

출력에는 message의 필드명, 번호, 타입과 service의 RPC 입출력 타입이 모두 포함되어 있다.

이를 `.proto` 포맷으로 옮기면 다음과 같다.

```proto
syntax = "proto3";

package auth;
option go_package = "../";

message VerifyRequest {
  string auth_data = 1;
}

message VerifyResponse {
  int32 status = 1;
  int32 access_level = 2;
}

message User {
  string name = 1;
  int32 flag = 2;
}

service AuthService {
  rpc Verify(VerifyRequest) returns (VerifyResponse);
}
```

```proto
syntax = "proto3";

package secret;
option go_package = "../";

message SecretTitle {
  int32 access_level = 1;
  string title = 2;
}

message SecretTitlesRequest {
  string token = 1;
}

message SecretTitlesResponse {
  int32 status = 1;
  repeated SecretTitle secret_titles = 2;
}

message SecretRequest {
  string token = 1;
  int32 secret_idx = 2;
}

message SecretResponse {
  int32 status = 1;
  string content = 2;
}

message FlagRequest {
  string token = 1;
  string hidden = 2;
}

message FlagResponse {
  int32 status = 1;
  string flag = 2;
}

service SecretService {
  rpc SecretTitles(SecretTitlesRequest) returns (SecretTitlesResponse);
  rpc Secret(SecretRequest) returns (SecretResponse);
  rpc Flag(FlagRequest) returns (FlagResponse);
}
```

package secret과 service SecretService로부터 서비스 이름 secret.SecretService를 복원할 수 있다.

따라서 전체 RPC 경로는 아래 네 개다.

```text
/auth.AuthService/Verify
/secret.SecretService/SecretTitles
/secret.SecretService/Secret
/secret.SecretService/Flag
```

`Verify`, `SecretTitles`, `Secret`은 기존 client stub의 `Invoke` 경로에서도 확인할 수 있다. 반면 분석한 최종 바이너리에서는 `FlagRequest`, `FlagResponse` message 타입이 존재하지만 `secretServiceClient.Flag` stub은 확인되지 않는다. 

request/response message가 있다는 사실만으로 실제 RPC가 정의되어 있다고 단정할 수는 없지만, `secret.proto` descriptor에는 다음 method가 명시되어 있다.

```proto
rpc Flag(FlagRequest) returns (FlagResponse);
```

따라서 클라이언트 UI에서 숨겨진 `Flag` RPC가 서버 인터페이스에는 존재하며, `FlagRequest`에 `token`과 `hidden`을 넣어 `/secret.SecretService/Flag`를 직접 호출해야 한다는 사실을 알 수 있다. 

### Token 검증 

토큰 검증은 `protoss_58/internal/auth.VerifyToken` 이 한다.

```asm
lea     rcx, sep
mov     edi, 1
call    strings_genSplit
; authData를 '.'으로 분리

mov     ecx, 10h
mov     edi, 40h
call    strconv_ParseInt
; parts[1]을 16진수 정수로 파싱

call    protoss_58_pkg_utils_DecodeBase58
; parts[0]을 seed 기반 Base58로 디코딩

call    google_golang_org_protobuf_proto_Unmarshal
; 결과를 User 메시지로 역직렬화
```

토큰은 `<base58>.<seed_hex>` 형식이다.

뒤쪽 문자열을 16진수 seed로 파싱한 뒤, 해당 seed로 Base58 알파벳을 복원한다. 이후 앞쪽 문자열을 디코딩하고, 결과를 `User` 메시지로 역직렬화한다

디컴파일 결과의 호출을 Go 코드로 옮기면 다음과 같은 형태다.

```Go
var user User
err := proto.Unmarshal(decoded, &user)
```

[proto.Unmarshal](https://pkg.go.dev/google.golang.org/protobuf/proto#Unmarshal)은 wire-format 바이트열을 주어진 Protobuf message에 파싱한다.

검증 조건은 다음 세 cmp에서 확인할 수 있다.

```asm
cmp     edx, 0DEADh
jnz     short loc_810166

cmp     rdx, 9
jnz     short loc_810166

mov     rdx, 65646E616D6D6F63h
cmp     [rcx], rdx
jnz     short loc_810166

cmp     byte ptr [rcx+8], 72h
jnz     short loc_810166

mov     eax, 1
```

조건은 다음과 같다.

```
User.flag == 0xDEAD
User.name == "commander"
```

`65646E616D6D6F63`은 리틀 엔디안으로 `"commande"`이구, 마지막 `"r"`은 따로 비교한다.

VerifyToken의 반환값은 단순한 성공 여부가 아니라 access level이다.

```text
0: seed 파싱, Base58 디코딩, Protobuf 역직렬화 실패
1: flag == 0xDEAD && name == "commander"
2: flag == 1
3: 그 외의 정상적으로 파싱된 User
```

기본 클라이언트는 `GenerateAuthData("guest", 1)`로 토큰을 만들기 때문에 access level 2를 받는다.

Level 1을 얻으려면 다음 메시지를 직렬화해야 한다.

```go
User{
    Name: "commander",
    Flag: 0xDEAD,
}
```

```Go
payload, err := proto.Marshal(user)
```

이때 호출되는 [proto.Marshal](https://pkg.go.dev/google.golang.org/protobuf/proto#Marshal)은 message를 Protobuf wire format으로 변환한다. 위 구조체의 메모리 영역을 덤프하는 것이 아니라, `.proto`에 정의된 field number와 타입을 사용해 새로운 바이트열을 만든다.

`User`의 schema는 다음과 같다.

```
message User {
  string name = 1;
  int32 flag = 2;
}
```

`name`은 field 1의 string이므로 wire type은 `LEN(2)`다.

```
(1 << 3) | 2 = 0x0A
```

문자열 `commander`의 길이는 9이므로 그 뒤에 `09`와 UTF-8 바이트가 이어진다.

```
0A                         # field 1, wire type LEN
09                         # 문자열 길이
63 6F 6D 6D 61 6E 64 65 72 # "commander"
```

`flag`는 field 2의 `int32`이므로 wire type은 `VARINT(0)`이다.

```
(2 << 3) | 0 = 0x10
```

`0xDEAD`, 즉 57005를 varint로 인코딩하면 `AD BD 03`이 된다.

```
10       # field 2, wire type VARINT
AD BD 03 # 57005
```

따라서 이 Go 구현에서 생성되는 최종 바이트열은 다음과 같다.

```
0a09636f6d6d616e64657210adbd03
```

### Base58 Token 생성 

`EncodeBase58`은 문제에서 구현된 커스텀 함수로 Bitcoin Base58 알파벳에서 0, O, I, l을 제외한 58개 문자를 사용하고, 이를 seed 기반 Fisher–Yates 방식으로 섞는다.. 

```go
alphabet := []rune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
r := rand.New(rand.NewSource(seed))

for i := len(alphabet) - 1; i > 0; i-- {
    j := r.Intn(i + 1)
    alphabet[i], alphabet[j] = alphabet[j], alphabet[i]
}
```

알파벳을 섞는 부분을 제외하면 일반적인 Base58 변환이다.

이때, seed를 `0x1337` 로 고르면 아래와 같은 결과를 얻는다. 

```text
alphabet = "Ztcug2VSvDqQLTr5HhmxzpMeGKdANBYWyPnkwjC7XR6b8iasEF4o19Jf3U"
encoded  = "HHnNZmYWpNmZszuUZ8Eu"
token    = "HHnNZmYWpNmZszuUZ8Eu.1337"
```

seed는 `strconv.ParseInt(parts[1], 16, 64)` 로 파싱되므로 토큰 뒤에는 seed의 hex값인 `1337`을 붙여야 한다.

### Hidden 검증 

`FlagRequest.hidden`은 `protoss_58/internal/auth.VerifyFlag`에서 별도로 검증된다.

입력 길이는 18바이트이며, 각 바이트는 다음 순서로 변환된다.

```text
val = byte ^ 0x44
val = ROL(val, 5)
val = val ^ (다음 바이트, 마지막이면 0xA5)
val = ROL(val, 4)
```

마지막 바이트에서는 `next_byte` 대신 `0xA5`를 사용한다.

변환된 바이트열은 3바이트 단위로 다시 4개의 6비트 값으로 나뉜다.앞의 세 값에는 각 바이트의 상위 6비트가 들어가고, 네 번째 값에는 세 바이트의 하위 2비트가 결합된다.

```
a = byte0 >> 2
b = byte1 >> 2
c = byte2 >> 2
d = ((byte0 & 3) << 4) | ((byte1 & 3) << 2) | (byte2 & 3)
```

마지막으로 각 6비트 값을 커스텀 알파벳으로 치환한 결과가 하드코딩된 문자열과 같아야 한다.

```text
alphabet = "4E6nQpOkBcWmIfXorxGhg_z81qC3sv79DlRSN5PHeUZAwVYuat0TF2djJbKLyMi"
expected = "lScv9oQ6VgELTPBdHnxp9dND"
```

모든 변환은 역연산이 가능하다. 

### Solve

`Hidden` 역산: 

```python
ALPHABET = "4E6nQpOkBcWmIfXorxGhg_z81qC3sv79DlRSN5PHeUZAwVYuat0TF2djJbKLyMi"
EXPECTED = "lScv9oQ6VgELTPBdHnxp9dND"
LENGTH = 18
TAIL = 0xA5


def ror(value, count):
    return ((value >> count) | (value << (8 - count))) & 0xFF

indices = [ALPHABET.index(char) for char in EXPECTED]

packed = bytearray()
for i in range(0, len(indices), 4):
    a, b, c, d = indices[i:i + 4]
    packed += bytes([
        (a << 2) | ((d & 0x30) >> 4),
        (b << 2) | ((d & 0x0C) >> 2),
        (c << 2) | (d & 0x03),
    ])

hidden = bytearray(LENGTH)
for i in range(LENGTH - 1, -1, -1):
    value = ror(packed[i], 4)
    value ^= hidden[i + 1] if i < LENGTH - 1 else TAIL
    value = ror(value, 5)
    value ^= 0x44
    hidden[i] = value

print(bytes(hidden).decode())
print(bytes(hidden).hex())
```

```text
My_1ife_F0r_Aiur!!
4d795f316966655f4630725f416975722121
```

앞에서 만든 token과 `Hidden` 을 복원한 `FlagRequest` 에 넣으면 된다.

```json
{
  "token": "HHnNZmYWpNmZszuUZ8Eu.1337",
  "hidden": "My_1ife_F0r_Aiur!!"
}
```

이제 복원한 `secret.proto`를 Yaak 같은 gRPC 클라이언트에 등록하고 `/secret.SecretService/Flag`를 직접 호출하면 된다. 

요청이 성공하면 `FlagResponse.status`가 1이 되고 `flag` 필드로 플래그가 반환된다.

![](images/Codegate_CTF_Quals_2025_3.png)

### Reference

- [gRPC Go](https://github.com/grpc/grpc-go/tree/v1.70.0)
- [protoc-gen-go-grpc](https://github.com/grpc/grpc-go/tree/v1.70.0/cmd/protoc-gen-go-grpc)
- [Protocol Buffers Go](https://github.com/protocolbuffers/protobuf-go/tree/v1.36.5)
- https://cshep.me/articles/intro-to-grpc
