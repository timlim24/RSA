## Launch Instructions

1. **Server Launch:** Open a terminal and run the `server.py` file: 
	`python server.py` 
	The server will start listening on port 9001.

2. **Client Launch:** Open a new terminal and run the `client.py` file: 
	`python client.py` 
	Multiple clients can be launched in different terminals to test the chat.

## Implementation Details

- **RSA Key Generation:** Both the server and the client generate key pairs (public and private) upon startup using the RSA algorithm and Miller-Rabin primality tests.
    
- **Public Key Exchange:** The client and server exchange public keys via JSON packets to establish a secure channel for session key transmission.
    
- **Session Secret Transmission:**
    - The server generates a random 1024-bit number (`self.secret`) to be used as a symmetric key.
    - The server calculates a SHA-256 hash of this secret.
    - The secret is encrypted with the client's public key and sent along with the hash.
        
- **Secret Verification:** The client decrypts the secret using its private key, calculates its hash, and compares it with the one received from the server.
    
- **Hashing:** Before sending any text, the program calculates its SHA-256 hash to verify its integrity.
    
- **Encryption (XOR):** The message text is encrypted using the XOR operation with the shared 1024-bit secret.
    
- **Decryption and Integrity Check:** The receiver extracts the data from JSON and performs XOR decryption. After that, the hash of the received text is calculated: if it does not match the sent hash, the program issues a data integrity violation warning.

## Usage example

![](usage_example.png)


