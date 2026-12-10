# Private Proof

Prove "I am over 18" to a website, and optionally reveal chosen attributes such as your country, without revealing your name, birth date or ID document. The website learns one bit (plus anything you explicitly choose to share).

Zero dependencies, no build step. All cryptography uses WebCrypto (`crypto.subtle`, ECDSA P-256 and SHA-256) plus a small synchronous pure-JS SHA-256 for hash chains. It runs in modern browsers and in Node 24.

