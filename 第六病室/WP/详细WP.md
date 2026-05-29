# 第六病室 WP

## 总体思路

这题表面上像一个输入 flag 后判断对错的 Windows crackme，但真正的比较逻辑被拆散到了几个位置：

1. 六份病房记录被塞进了 `.rsrc` 资源段。
2. 前五份病房记录会参与动态密钥生成。
3. 真正的目标值不是直接存储，而是在异常处理路径里恢复。
4. TLS 回调会在检测到调试器时给目标值加扰动。

如果单纯把程序挂进调试器里，从 `strcmp` 一类的思路硬追，通常会先踩到两个坑：

- `flag{patient_06_is_gone}` 是假 flag。
- 调试器会影响 TLS 分支，从而污染动态观察到的目标值。

因此本题更稳定的处理方式是静态重写：

1. 从资源段里恢复病房记录。
2. 重写前五份记录的哈希和 PRNG 逻辑，导出动态 key。
3. 提取二进制里的目标数组。
4. 对最终变换做逆向，还原真实 flag。

## 第一步：确认程序主流程

先确认主逻辑。

程序启动后会打印：

```text
Abandoned Archive Terminal
Requesting sixth ward access phrase:
> 
```

主流程可以概括为：

1. 安装异常处理器。
2. 读取用户输入。
3. 如果输入是 fake flag，直接拒绝。
4. 如果输入不符合 flag 形状，也直接拒绝。
5. 读取六份病房记录。
6. 用前五份病房记录生成动态密钥。
7. 触发一次异常，让 VEH 恢复真实目标值。
8. 把输入做同样的变换，再和恢复出的目标值比较。

这一层可以先得到两点结论：

- 真正校验前，必须经过 `TriggerSixthWardPath()`。
- 存在一个专门处理 fake flag 的分支。

## 第二步：先排除 fake flag

在病房记录 `room3.txt` 里能看到：

```text
flag{patient_06_is_gone}
```

而程序本身也显式判断：

```cpp
bool IsFakeFlag(const std::string& input) {
    return input == "flag{patient_06_is_gone}";
}
```

也就是说这个字符串是故意喂给选手的误导项。

输入它以后程序会输出：

```text
Patient record located. Archive record damaged. Access denied.
```

因此这一步可以直接把这个 flag 排除掉。

## 第三步：提取六份病房记录

房间记录不是普通字符串，而是通过资源 API 从 `.rsrc` 里读出来的：

```cpp
HRSRC resource_info = FindResourceA(nullptr, MAKEINTRESOURCEA(resource_id), RT_RCDATA);
HGLOBAL resource_handle = LoadResource(nullptr, resource_info);
const auto* resource_bytes = static_cast<const char*>(LockResource(resource_handle));
```

因此要先把六份资源文本完整拿出来。

这里最容易忽略的一点是：

**每份资源文本末尾的换行也会参与哈希。**

如果手动抄写文本或者 `.strip()` 掉末尾换行，最终算出来的 key 会不对。

前五份用于密钥生成的文本是：

### room1.txt

```text
Ward I - Bed 03
1949-07-14 02:11
Patient found sleepwalking with both hands bloodied from scratching the west wall.
Orderlies report he stops only when the corridor clock is covered.
```

### room2.txt

```text
Ward II - Bed 06
1949-07-19 04:26
Patient repeats "seven turns, then silence" whenever the overhead lamp flickers.
He insists the date on his chart changes after midnight rounds.
```

### room3.txt

```text
Ward III - Bed 02
1949-07-21 01:03
Patient claims the corridor counts backwards from six whenever the nurses pass the steel door.
Sedation ineffective. Writing recovered from blanket hem: flag{patient_06_is_gone}
```

### room4.txt

```text
Ward IV - Bed 09
1949-07-27 03:40
Patient cannot remember his own name but can recite the admissions ledger in reverse order.
Morning staff found his chart rewritten in a hand matching no known employee.
```

### room5.txt

```text
Ward V - Bed 01
1949-08-01 00:32
Nurse note: records moved from the archive cabinet after lights-out, then returned damp and warm.
Recommend sealing the sixth-room ledger separately from the others.
```

第六份记录存在，但不参与 key derivation。

## 第四步：重写动态密钥生成逻辑

程序里 `DeriveDynamicKey()` 的流程很短，直接照着重写就行。

### 4.1 rolling hash

每份文本的哈希：

```cpp
acc = ((acc << 5) - acc + byte + index) & 0xFFFFFFFFFFFFFFFFULL;
```

初值是：

```text
0x45D9F3B
```

### 4.2 用五个哈希混成 seed

```cpp
state ^= hashes[index] + (index * 0x9E3779B97F4A7C15ULL);
state = (state << 7) | (state >> (64 - 7));
```

初值是：

```text
0xC0FFEE1234ABCDEF
```

### 4.3 PRNG 生成 key

程序使用的是 `xorshift64*`：

```cpp
state ^= state >> 12;
state ^= state << 25;
state ^= state >> 27;
state = state * 0x2545F4914F6CDD1DULL;
```

每次取最高字节：

```cpp
(state >> 56) & 0xFF
```

生成长度与 flag 长度一致的 key。当前题目里 flag 长度是 34。

## 第五步：提取真实目标值

二进制内置的是两组数组：

- `kEncryptedTarget`
- `kDecryptXor`

其值为：

```text
encrypted_target = [251, 11, 19, 13, 152, 204, 184, 31, 49, 117, 130, 40, 105, 206, 157, 46, 228, 41, 219, 65, 218, 250, 44, 97, 246, 251, 189, 183, 67, 192, 155, 191, 121, 206]
decrypt_xor     = [65, 76, 87, 98, 109, 120, 131, 142, 153, 164, 175, 186, 197, 208, 219, 230, 241, 252, 7, 18, 29, 40, 51, 62, 73, 84, 95, 106, 117, 128, 139, 150, 161, 172]
```

程序不是直接把它们拼出来比较，而是走 VEH。

在异常处理器里，真实目标值恢复逻辑是：

```cpp
(kEncryptedTarget[index] ^ kDecryptXor[index]) ^ tls_bias
```

正常运行时：

```text
tls_bias = 0
```

因此静态做题时，直接计算：

```python
plaintext_target = bytes(a ^ b for a, b in zip(encrypted_target, decrypt_xor))
```

即可。

## 第六步：理解 TLS 回调为什么会污染调试结果

TLS 回调在 `main()` 之前执行，会调用：

- `IsDebuggerPresent()`
- `NtQueryInformationProcess(ProcessDebugPort)`

如果检测到调试器，就会修改全局 `g_tls_bias`。

这个扰动后续会被拿去异或目标值，所以：

- 程序不会直接崩
- 但调试器里看到的真实目标值，可能已经被改过

这题的 anti-debug 不重，目的不是卡死，而是说明：

> 如果只靠动态 dump 内存而不理解初始化路径，拿到的可能不是干净数据。

因此更稳定的方案依然是静态重写。

## 第七步：逆向输入变换

比较前输入会经过 `TransformInput()`。

流程如下：

### 7.1 先与 key 异或

```cpp
value = input[i] ^ key[i];
```

### 7.2 再做按位置区分的旋转

- 偶数位：左旋 3 位
- 奇数位：右旋 2 位

### 7.3 再做一次位置相关异或

```cpp
value ^= ((i * 7 + 0x13) & 0xFF);
```

### 7.4 最后每 4 字节做重排

程序实现的重排是：

```text
[0, 1, 2, 3] -> [2, 0, 3, 1]
```

因此做逆向时，需要反过来：

1. 先反重排
2. 再撤销 `((i * 7 + 0x13) & 0xFF)` 的异或
3. 再做反旋转
4. 最后异或回 key

因为整个流程是可逆的，所以只要 key 和 `plaintext_target` 都正确，就能直接还原 flag。

## 第八步：写求解脚本

完整脚本如下。

```python
from __future__ import annotations

ROOM_RECORDS = [
    """Ward I - Bed 03
1949-07-14 02:11
Patient found sleepwalking with both hands bloodied from scratching the west wall.
Orderlies report he stops only when the corridor clock is covered.
""",
    """Ward II - Bed 06
1949-07-19 04:26
Patient repeats "seven turns, then silence" whenever the overhead lamp flickers.
He insists the date on his chart changes after midnight rounds.
""",
    """Ward III - Bed 02
1949-07-21 01:03
Patient claims the corridor counts backwards from six whenever the nurses pass the steel door.
Sedation ineffective. Writing recovered from blanket hem: flag{patient_06_is_gone}
""",
    """Ward IV - Bed 09
1949-07-27 03:40
Patient cannot remember his own name but can recite the admissions ledger in reverse order.
Morning staff found his chart rewritten in a hand matching no known employee.
""",
    """Ward V - Bed 01
1949-08-01 00:32
Nurse note: records moved from the archive cabinet after lights-out, then returned damp and warm.
Recommend sealing the sixth-room ledger separately from the others.
""",
]

ENCRYPTED_TARGET = [
    251, 11, 19, 13, 152, 204, 184, 31, 49, 117, 130, 40, 105, 206, 157, 46,
    228, 41, 219, 65, 218, 250, 44, 97, 246, 251, 189, 183, 67, 192, 155, 191,
    121, 206,
]

DECRYPT_XOR = [
    65, 76, 87, 98, 109, 120, 131, 142, 153, 164, 175, 186, 197, 208, 219, 230,
    241, 252, 7, 18, 29, 40, 51, 62, 73, 84, 95, 106, 117, 128, 139, 150, 161,
    172,
]

GROUP_MAP_INVERSE = [1, 3, 0, 2]
U64_MASK = 0xFFFFFFFFFFFFFFFF


def rotate_left(value: int, shift: int, width: int = 8) -> int:
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value << shift) | (value >> (width - shift))) & mask


def rotate_right(value: int, shift: int, width: int = 8) -> int:
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value >> shift) | (value << (width - shift))) & mask


def rolling_hash(text: str) -> int:
    acc = 0x45D9F3B
    for index, byte in enumerate(text.encode("utf-8")):
        acc = ((acc << 5) - acc + byte + index) & U64_MASK
    return acc


def seed_from_hashes(hashes: list[int]) -> int:
    state = 0xC0FFEE1234ABCDEF
    for index, value in enumerate(hashes):
        state ^= (value + index * 0x9E3779B97F4A7C15) & U64_MASK
        state = rotate_left(state, 7, 64)
    return state


def xorshift64star(state: int) -> int:
    state &= U64_MASK
    state ^= (state >> 12) & U64_MASK
    state ^= (state << 25) & U64_MASK
    state ^= (state >> 27) & U64_MASK
    return (state * 0x2545F4914F6CDD1D) & U64_MASK


def derive_key(seed: int, length: int) -> bytes:
    state = seed
    out = bytearray()
    for _ in range(length):
        state = xorshift64star(state)
        out.append((state >> 56) & 0xFF)
    return bytes(out)


def unswap_groups(data: bytes) -> bytes:
    out = bytearray(len(data))
    for offset in range(0, len(data), 4):
        group = data[offset : offset + 4]
        if len(group) < 4:
            out[offset : offset + len(group)] = group
            continue
        for index, mapped_index in enumerate(GROUP_MAP_INVERSE):
            out[offset + index] = group[mapped_index]
    return bytes(out)


def inverse_transform(target: bytes, key: bytes) -> bytes:
    unswapped = unswap_groups(target)
    recovered = bytearray()
    for index, value in enumerate(unswapped):
        unmixed = value ^ ((index * 7 + 0x13) & 0xFF)
        if index % 2 == 0:
            unmixed = rotate_right(unmixed, 3)
        else:
            unmixed = rotate_left(unmixed, 2)
        recovered.append(unmixed ^ key[index])
    return bytes(recovered)


def main() -> None:
    record_hashes = [rolling_hash(record) for record in ROOM_RECORDS]
    seed = seed_from_hashes(record_hashes)
    key = derive_key(seed, len(ENCRYPTED_TARGET))
    plaintext_target = bytes(a ^ b for a, b in zip(ENCRYPTED_TARGET, DECRYPT_XOR))
    flag = inverse_transform(plaintext_target, key).decode("utf-8")
    print(flag)


if __name__ == "__main__":
    main()
```

## 第九步：运行结果

脚本运行后输出：

```text
flag{the_sixth_ward_remembers_all}
```

## 最终答案

```text
flag{the_sixth_ward_remembers_all}
```
