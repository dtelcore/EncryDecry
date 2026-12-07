
How It Works (4 Steps)

1. Pick two primes: Choose two secret prime numbers, \(p\) and \(q\).
2. Make the modulus: Multiply them to get \(n = p \times q\).
3. Create the keys: Pick a public exponent \(e\) and calculate a matching private exponent \(d\) using modular math (based on \((p-1)(q-1)\)). Share \((n, e)\) as the public key; keep \(d\) secret as the private key.
4. Encrypt and decrypt: Turn a message into a number \(m\).
	• Encrypt: \(c = m^e \bmod n\)
	• Decrypt: \(m = c^d \bmod n\)

Tiny Example (\(p = 3\), \(q = 11\))

• Modulus: \(n = 3 \times 11 = 33\)
• Helper number: \((3-1)(11-1) = 2 \times 10 = 20\)
• Keys: Choose \(e = 3\) (public). The matching private key is \(d = 7\) (since \(3 \times 7 = 21\), which leaves a remainder of \(1\) when divided by \(20\)).
• Encrypt \(m = 5\): \(5^3 \bmod 33 = 125 \bmod 33 = 26\) (ciphertext).
• Decrypt \(c = 26\): \(26^7 \bmod 33 = 5\) (back to the original message).