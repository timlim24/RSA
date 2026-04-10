import socket
import threading

import secrets
import math
import json
import hashlib

def is_prime(num: int, iter_amount: int):
    # Тест простоти Міллера - Рабіна
    # Імовірність помилки ≤ 1 / (4 ** k)

    if num % 2 == 0:
        return False

    m = (num - 1) // 2
    t = 1

    while m % 2 == 0:
        m = m // 2
        t += 1

    for _ in range(iter_amount):
        # діапазон [2, num-2]

        a = secrets.randbelow(num - 4) + 2
        u = pow(a, m, num) # (a ** m) % num

        if u != 1:
            j = 1
            while u != num - 1 and j < t:
                u = pow(u, 2, num)
                j += 1

            if u != num - 1:
                return False

    return True

def random_prime(length: int):
    num = (1 << length - 1) | secrets.randbits(length - 1)

    while not is_prime(num, 40):
        num = (1 << 1023) | secrets.randbits(1023)

    return num

def euclidean_algorithm(a, b):
    # gcd(a, b) = a * x + b * y

    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = euclidean_algorithm(b % a, a)

    x = y1 - (b // a) * x1
    y = x1

    return gcd, x, y

def modular_inverse(num: int, mod: int):
    gcd, x, _ = euclidean_algorithm(num, mod)
    if gcd != 1:
        raise ValueError('Modular inverse does not exist, numbers are not coprime')
    else:
        return x % mod

def xor(message: bytes, key: int):
    #  encryption or decryption

    key_bytes = key.to_bytes((key.bit_length() + 7) // 8, 'big')

    result = bytearray()

    for i, curr_byte in enumerate(message):
        result.append(curr_byte ^ key_bytes[i % len(key_bytes)])

    return result

class Server:

    def __init__(self, port: int) -> None:
        self.host = '127.0.0.1'
        self.port = port
        self.clients = []
        self.username_lookup = {}
        self.s = socket.socket(socket.AF_INET,socket.SOCK_STREAM) # TCP connection

        self.c_public_keys = {}

    def start(self):
        self.s.bind((self.host, self.port))
        self.s.listen(100)

        # generate keys ...

        e = 65537 # тому що це 0b10000000000000001, легко обчислювати

        while True:
            p = random_prime(1024)
            q = random_prime(1024)

            n = p*q
            phi = (p - 1) * (q - 1)

            if math.gcd(e, phi) == 1:
                break

        d = modular_inverse(e, phi)

        self.public_key = {'e' : e, 'n' : n}
        self.secret_key = {'d' : d, 'n' : n}

        self.secret = secrets.randbits(1024)

        while True:
            c, addr = self.s.accept()
            username = c.recv(1024).decode()
            print(f"{username} tries to connect")
            self.broadcast(f'new person has joined: {username}')
            self.username_lookup[c] = username
            self.clients.append(c)

            # send public key to the client

            c.send(json.dumps(self.public_key).encode())

            data = c.recv(4096).decode()
            c_public_key = json.loads(data)
            self.c_public_keys[c] = c_public_key

            # encrypt the secret with the clients public key

            # Хеш
            secret_hash = hashlib.sha256(str(self.secret).encode()).hexdigest()

            # Надійний, якщо повідомлення коротше 2048 bit

            secret_encrypted = pow(self.secret, self.c_public_keys[c]['e'], self.c_public_keys[c]['n'])

            # send the encrypted secret to a client

            c.send(json.dumps({'secret' : secret_encrypted, 'hash' : secret_hash}).encode())

            threading.Thread(target=self.handle_client,args=(c,addr,)).start()

    def broadcast(self, msg: str):
        for client in self.clients:
            message = msg.encode()
            message_hash = hashlib.sha256(message).hexdigest()

            # encrypt the message

            message_encrypted = xor(message, self.secret).hex()

            client.send(json.dumps({'message' : message_encrypted, 'hash' : message_hash}).encode())

    def handle_client(self, c: socket, addr):
        while True:
            try:
                msg = c.recv(1024)

                for client in self.clients:
                    if client != c:
                        client.send(msg)

            except (ConnectionResetError, ConnectionAbortedError):
            # Це обробляє закриття вікна терміналу
                break

        if c in self.clients:
            self.clients.remove(c)
        c.close()

if __name__ == "__main__":
    s = Server(9001)
    s.start()
