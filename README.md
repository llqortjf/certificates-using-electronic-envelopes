A system in which the research institute securely issues a quality assurance certificate and the company can securely verify it.

## code structure

**MainA**

The page where researchers log in.

A quality guarantee certificate is made here.

**MainB**

The company checks the quality assurance certificate.

A company must possess its own private key to view the quality assurance certificate.

**Envelope**

It has functions for digital signatures and digital envelopes.

It generates a digital signature, verifies it, and then creates a digital envelope.

It also has a function to decrypt it.

**SaveUser**

This is a sign-up class for registering a researcher's account.

The hash values ​​of the ID, salt, and password generated through sign-up are saved to users.txt.

**User**

An object that stores the researcher's salt and hash values

**Hash**

SHA-256 Hash Value Generation and Comparison
