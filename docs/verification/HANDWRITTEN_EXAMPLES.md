# Detailed Handwritten Verification Examples

These examples are designed for handwritten submission.  Full Blowfish has
16 rounds, 32-bit halves, 18 P-array entries, and four 256-entry S-boxes, so a
complete hand calculation would be too long.  For verification, use a reduced
4-round version with the same Feistel idea: XOR with a round key, apply an
S-box-based F function, XOR the other half, and swap.

## 1. Blowfish-Style 4-Round Feistel Verification

### Reduced Parameters

Plaintext block:

```text
L0 = 0x12
R0 = 0x34
```

Round keys:

```text
P1 = 0x3A
P2 = 0xC6
P3 = 0x55
P4 = 0x9F
P5 = 0x12
P6 = 0xE8
```

Small S-boxes, indexed by one hexadecimal nibble:

```text
S1 = [07,1C,29,3D,4A,5E,63,78,84,91,A6,B3,C7,D2,E9,F5]
S2 = [11,24,32,45,59,6B,70,8C,9D,A1,B8,C4,D6,EA,F0,0F]
S3 = [03,15,2A,36,4F,51,6D,79,82,94,AF,BD,C1,D7,E3,FE]
S4 = [09,18,27,3B,40,5C,6E,73,88,96,AA,B9,CD,D8,E1,F2]
```

Reduced F function:

```text
x = ab in hex, where a is high nibble and b is low nibble
t1 = (S1[a] + S2[b]) mod 256
t2 = t1 XOR S3[a XOR b]
F(x) = (t2 + S4[(a+b) mod 16]) mod 256
```

Round formula:

```text
L = L XOR Pi
R = R XOR F(L)
swap(L, R)
```

After round 4, undo the last swap and apply final whitening:

```text
R = R XOR P5
L = L XOR P6
```

### Round 1

```text
Start: L0 = 0x12, R0 = 0x34

L = L0 XOR P1
  = 0x12 XOR 0x3A
  = 0x28

x = 0x28, so a = 2 and b = 8

t1 = S1[2] + S2[8] mod 256
   = 0x29 + 0x9D
   = 0xC6

t2 = t1 XOR S3[2 XOR 8]
   = 0xC6 XOR S3[0xA]
   = 0xC6 XOR 0xAF
   = 0x69

F(0x28) = t2 + S4[(2+8) mod 16] mod 256
        = 0x69 + S4[0xA]
        = 0x69 + 0xAA
        = 0x113 mod 0x100
        = 0x13

R = R0 XOR F(L)
  = 0x34 XOR 0x13
  = 0x27

Swap:
L1 = 0x27, R1 = 0x28
```

### Round 2

```text
L = L1 XOR P2
  = 0x27 XOR 0xC6
  = 0xE1

x = 0xE1, so a = E and b = 1

t1 = S1[E] + S2[1] mod 256
   = 0xE9 + 0x24
   = 0x10D mod 0x100
   = 0x0D

t2 = t1 XOR S3[E XOR 1]
   = 0x0D XOR S3[F]
   = 0x0D XOR 0xFE
   = 0xF3

F(0xE1) = t2 + S4[(E+1) mod 16] mod 256
        = 0xF3 + S4[F]
        = 0xF3 + 0xF2
        = 0x1E5 mod 0x100
        = 0xE5

R = R1 XOR F(L)
  = 0x28 XOR 0xE5
  = 0xCD

Swap:
L2 = 0xCD, R2 = 0xE1
```

### Round 3

```text
L = L2 XOR P3
  = 0xCD XOR 0x55
  = 0x98

x = 0x98, so a = 9 and b = 8

t1 = S1[9] + S2[8] mod 256
   = 0x91 + 0x9D
   = 0x12E mod 0x100
   = 0x2E

t2 = t1 XOR S3[9 XOR 8]
   = 0x2E XOR S3[1]
   = 0x2E XOR 0x15
   = 0x3B

F(0x98) = t2 + S4[(9+8) mod 16] mod 256
        = 0x3B + S4[1]
        = 0x3B + 0x18
        = 0x53

R = R2 XOR F(L)
  = 0xE1 XOR 0x53
  = 0xB2

Swap:
L3 = 0xB2, R3 = 0x98
```

### Round 4

```text
L = L3 XOR P4
  = 0xB2 XOR 0x9F
  = 0x2D

x = 0x2D, so a = 2 and b = D

t1 = S1[2] + S2[D] mod 256
   = 0x29 + 0xEA
   = 0x113 mod 0x100
   = 0x13

t2 = t1 XOR S3[2 XOR D]
   = 0x13 XOR S3[F]
   = 0x13 XOR 0xFE
   = 0xED

F(0x2D) = t2 + S4[(2+D) mod 16] mod 256
        = 0xED + S4[F]
        = 0xED + 0xF2
        = 0x1DF mod 0x100
        = 0xDF

R = R3 XOR F(L)
  = 0x98 XOR 0xDF
  = 0x47

Swap:
L4 = 0x47, R4 = 0x2D
```

### Final Whitening

```text
Undo final swap:
L = 0x2D, R = 0x47

R = R XOR P5
  = 0x47 XOR 0x12
  = 0x55

L = L XOR P6
  = 0x2D XOR 0xE8
  = 0xC5

Ciphertext = 0xC555
```

This verifies the Feistel mechanism used by the real `blowfish.py`: XOR with
round subkeys, pass one half through F, XOR the other half, and swap.

## 2. ChaCha20 Quarter-Round Verification

This uses the standard ChaCha20 quarter-round test input from RFC 8439.

Initial values:

```text
a = 0x11111111
b = 0x01020304
c = 0x9B8D6F43
d = 0x01234567
```

ChaCha20 operations:

```text
a = (a + b) mod 2^32
d = d XOR a
d = d <<< 16
c = (c + d) mod 2^32
b = b XOR c
b = b <<< 12
a = (a + b) mod 2^32
d = d XOR a
d = d <<< 8
c = (c + d) mod 2^32
b = b XOR c
b = b <<< 7
```

Detailed calculation:

```text
1) a = 0x11111111 + 0x01020304 = 0x12131415
   b = 0x01020304
   c = 0x9B8D6F43
   d = 0x01234567

2) d = 0x01234567 XOR 0x12131415 = 0x13305172

3) d = ROTL16(0x13305172) = 0x51721330

4) c = 0x9B8D6F43 + 0x51721330
     = 0xECFF8273

5) b = 0x01020304 XOR 0xECFF8273
     = 0xEDFD8177

6) b = ROTL12(0xEDFD8177)
     = 0xD8177EDF

7) a = 0x12131415 + 0xD8177EDF
     = 0xEA2A92F4

8) d = 0x51721330 XOR 0xEA2A92F4
     = 0xBB5881C4

9) d = ROTL8(0xBB5881C4)
     = 0x5881C4BB

10) c = 0xECFF8273 + 0x5881C4BB
      = 0x14581472E mod 2^32
      = 0x4581472E

11) b = 0xD8177EDF XOR 0x4581472E
      = 0x9D9639F1

12) b = ROTL7(0x9D9639F1)
      = 0xCB1CF8CE
```

Final quarter-round output:

```text
a = 0xEA2A92F4
b = 0xCB1CF8CE
c = 0x4581472E
d = 0x5881C4BB
```

The real ChaCha20 block function repeats quarter rounds in column and diagonal
patterns for 20 rounds.

## 3. ElGamal Encryption and Decryption Verification

Use small numbers so modular exponentiation can be shown by square-and-multiply.

Parameters:

```text
p = 467
g = 2
private key x = 127
public key y = g^x mod p = 2^127 mod 467 = 132
message m = 123
random encryption nonce k = 53
```

### Compute c1

```text
c1 = g^k mod p = 2^53 mod 467
53 = 32 + 16 + 4 + 1
```

Repeated squares:

```text
2^1  mod 467 = 2
2^2  mod 467 = 4
2^4  mod 467 = 16
2^8  mod 467 = 256
2^16 mod 467 = 156
2^32 mod 467 = 52
```

Multiply selected powers:

```text
2^53 = 2^(32+16+4+1)
     = 52 * 156 * 16 * 2 mod 467
```

Progressive modular calculation:

```text
result = 1
result = 1 * 2 mod 467 = 2
result = 2 * 16 mod 467 = 32
result = 32 * 156 mod 467 = 322
result = 322 * 52 mod 467 = 399

c1 = 399
```

### Compute Shared Secret

```text
shared = y^k mod p = 132^53 mod 467
53 = 32 + 16 + 4 + 1
```

Repeated squares:

```text
132^1  mod 467 = 132
132^2  mod 467 = 145
132^4  mod 467 = 10
132^8  mod 467 = 100
132^16 mod 467 = 193
132^32 mod 467 = 356
```

Progressive multiplication:

```text
result = 1
result = 1 * 132 mod 467 = 132
result = 132 * 10 mod 467 = 386
result = 386 * 193 mod 467 = 245
result = 245 * 356 mod 467 = 358

shared = 358
```

### Compute c2

```text
c2 = m * shared mod p
   = 123 * 358 mod 467
   = 44034 mod 467
   = 136

ciphertext = (c1, c2) = (399, 136)
```

### Decryption

The receiver computes:

```text
shared = c1^x mod p = 399^127 mod 467 = 358
```

Find inverse of 358 modulo 467:

```text
358^-1 mod 467 = 437

Check:
358 * 437 = 156446
156446 mod 467 = 1
```

Recover plaintext:

```text
m = c2 * shared^-1 mod p
  = 136 * 437 mod 467
  = 59432 mod 467
  = 123
```

Recovered message equals the original message, so ElGamal encryption and
decryption are verified.

## 4. Toy NTRU Polynomial Multiplication Verification

Use the same ring idea as the toy PQC module:

```text
N = 11
q = 32
Ring: Z_q[x] / (x^N - 1)
```

Polynomials:

```text
a(x) = 1 + 2x + x^3
b(x) = 2 + x + x^2
```

Multiply term by term:

```text
1 * (2 + x + x^2)      = 2 + x + x^2
2x * (2 + x + x^2)     = 4x + 2x^2 + 2x^3
x^3 * (2 + x + x^2)    = 2x^3 + x^4 + x^5
```

Combine like terms:

```text
constant: 2
x:        1x + 4x = 5x
x^2:      1x^2 + 2x^2 = 3x^2
x^3:      2x^3 + 2x^3 = 4x^3
x^4:      1x^4
x^5:      1x^5
```

So:

```text
a(x)b(x) = 2 + 5x + 3x^2 + 4x^3 + x^4 + x^5
```

Coefficient vector modulo 32:

```text
[2, 5, 3, 4, 1, 1, 0, 0, 0, 0, 0]
```

No wraparound occurs here because the highest degree is 5.  If a term such as
`x^12` appeared, it would wrap because `x^11 = 1`, so `x^12 = x`.
