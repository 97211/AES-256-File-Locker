from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

def encrypt_file(filename, password):
    salt = get_random_bytes(16)
    key = PBKDF2(password, salt, dkLen=32, count=600000)
    with open(filename, 'rb') as f:
        data = f.read()
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    with open(filename + '.enc', 'wb') as f:
        [f.write(x) for x in (salt, cipher.nonce, tag, ciphertext)]
    print("LOCKED:", filename + ".enc")

def decrypt_file(filename, password):
    with open(filename, 'rb') as f:
        salt, nonce, tag, ciphertext = [f.read(x) for x in (16, 16, 16, -1)]
    key = PBKDF2(password, salt, dkLen=32, count=600000)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    data = cipher.decrypt_and_verify(ciphertext, tag)
    with open(filename.replace('.enc', '.dec'), 'wb') as f:
        f.write(data)
    print("UNLOCKED")
