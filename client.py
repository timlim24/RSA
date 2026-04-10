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

class Client:
    def __init__(self, server_ip: str, port: int, username: str) -> None:
        self.server_ip = server_ip
        self.port = port
        self.username = username

    def init_connection(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.s.connect((self.server_ip, self.port))
        except Exception as e:
            print("[client]: could not connect to server: ", e)
            return

        self.s.send(self.username.encode())

        # create key pairs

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

        # exchange public keys

        data = self.s.recv(4096).decode()
        self.s_public_key = json.loads(data)

        self.s.send(json.dumps(self.public_key).encode())

        # receive the encrypted secret key

        data = self.s.recv(4096).decode()
        data = json.loads(data)
        secret_encrypted = data['secret']
        received_hash = data['hash']

        self.secret = pow(secret_encrypted, self.secret_key['d'], self.secret_key['n'])

        secret_hash = hashlib.sha256(str(self.secret).encode()).hexdigest()

        if received_hash != secret_hash:
            print('ERROR: Message integrity check failed. Secret may be corrupted or tampered with.')

        message_handler = threading.Thread(target=self.read_handler,args=())
        message_handler.start()
        input_handler = threading.Thread(target=self.write_handler,args=())
        input_handler.start()

    def read_handler(self):
        while True:
            data = self.s.recv(4096).decode()
            data = json.loads(data)
            message_encrypted = bytes.fromhex(data['message'])
            received_hash = data['hash']

            # decrypt message with the secrete key

            message = xor(message_encrypted, self.secret).decode()

            message_hash = hashlib.sha256(message.encode()).hexdigest()
            if received_hash != message_hash:
                print('ERROR: Message integrity check failed. Data may be corrupted or tampered with.')

            print(message)

    def write_handler(self):
        while True:
            message = input().encode()

            message_hash = hashlib.sha256(message).hexdigest()

            # encrypt message with the secrete key

            message_encrypted = xor(message, self.secret).hex()

            self.s.send(json.dumps({'message' : message_encrypted, 'hash' : message_hash}).encode())

if __name__ == "__main__":
    cl = Client("127.0.0.1", 9001, "b_g")
    cl.init_connection()
