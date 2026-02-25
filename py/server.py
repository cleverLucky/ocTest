from flask import Flask, request
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
import binascii
import struct

app = Flask(__name__)

# ======================
#   加载服务器的 RSA 私钥（必须替换成你真实的私钥 PEM）
# ======================
RSA_PRIVATE_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCNxp5/myfvjFBh
wCoGNlwUl5t8MdZAxVFL3SZMTw1pC7iJmaMwVIG+fHmC8Hk6CNiwUM13xkELGeyx
aDb30qzSr5fmD0YJnGIPqg33cf2uRLlef7v5BpNpWkPjx+Zx4fglQjUHh5MyBZDK
bz8eA5ilss821Ob5HaQkRFwILRIFyfYUo6zAMZ84CztaqnBuFJAw+d1gHVSXjlOl
B0XPyEGtgW+fMSWam9qZwDcgC/zgwtSE7GDlkYRbdIVV/14azoH7u1Cg4Cwv76Vc
2Xy3ben5OGZFl2wAKzNBdhdhEe9pMwJDryxdK4jFIkisTVqShc3y3RWFd9XY+Nj6
yyhbACrZAgMBAAECggEAB+vYATiHCQWlnBXjgzNYU7eLcsCfauuwuMoOELy9+rzd
PlA845S6fGJyBj8vVsRrGaF6Hr4PS50oMgVTmjxwIYQOuvDm2zScmf7IsabxzeHT
Guo3c24gSwZFvXKhd9gbSDb5xYZCqCHSztdbscPxAcO1e30hETwhu/usdLHSoaDA
zzcvdQMqGWHPAUSgkVOsFRbQkvo8U0zMjMjFPQvrvzr6lHdMUv2IgokaitJuLfqQ
4Dteqjf6YbJoer6BaBzsFTnM9z9nr3DUDhyX9LQ3u94zByq1LvUyMLzmihIDQ0vN
5k22m39G0Vv28CtfpB+bqnhXR5Y3StcT4spJ1oChbQKBgQDCAQ5qj4nWTmqql779
lopCKOO0YimTlEZ1Nsa4yP1rhWf1UwIj3yC8uFO28GkszyQgFQjMSTakS61wY8x3
q4yvff6/V0Kaepm9bFwcquWTslpI3uUXErN4Wnq17pzzE9lH/Rl4lsNOlrR4B5xA
aVHWmHEIciwZUTz0ZfbMNu0pKwKBgQC7FOlpJDDOuUzUIR5zSbcvGZJ3cxITQ3nY
HvibuJ4tHlSvNt5XWzJZL4tTv+SN/sjNjNbdC/BI+loq42bJ6criuVuPj0UiHSUA
db8E7ktjcBkVIDIV+3J56R6e+RhZq27CB1EZmdtmQJkv7RO9d6zWju043p3G2aWQ
IpQiqc8yCwKBgBClNI5yCFqJ2d8PLAToAK7SgU79ySFvbGgsLfq2y/+Ir7W9zIY1
Y8KtcglVMUD1+NyD0YBtm7GXCKeG+Ikf/+8iuVPDceR9NmmpPXH8O7xjZhmwfilv
olRmNvcbJP46Kr9heOj+zn0UsyFFTeO85Zeq9q/J0/zMGpXBld5JrCmHAoGBAJJN
CTebALw5NrbRa5G2/RVNRzg4edMsunVjywFkP/aCuLEJFJl2DQqn3qpQ73iH3hq4
4DKfKnq3pZnSmcifF3V0hQDghqzl49DXQ9mkTLpnqIXX1rNQHzbtMnAZ1owRP51m
wWpm4qe1LtbG7OAHXdewkB0gInymKg5srDHrX8f/AoGAVQgxSlqJpmf6zIPBC/6y
cv4Kf7VP9QS4gi4TUgp+EYJ78SLiFabgILd11RjtGr7RJUhENBvBF2CtNW4sirvS
sX4RRYIgoyaFIgRjHJa259Paf/3Utc2mT61ZQz8sTkdtJw//xVn//Zd68rK20HDn
BTzaYqeuMe+Diq2L3hOs6PM=
-----END PRIVATE KEY-----
"""

# 加载私钥（只加载一次）
try:
    private_key = serialization.load_pem_private_key(
        RSA_PRIVATE_PEM.encode('utf-8'),
        password=None,  # 如果私钥有密码，请在这里提供 bytes 类型密码
    )
    print(f"RSA 私钥加载成功，密钥长度: {private_key.key_size} 位")
except Exception as e:
    print(f"私钥加载失败: {e}")
    raise

@app.route('/hybrid', methods=['POST'])
def hybrid_decrypt():
    data = request.get_data()
    print(f"\n收到 /hybrid 请求，总长度: {len(data)} 字节")

    if len(data) < 2 + 16 + 16:  # 至少要有长度(2) + 最短加密key + IV
        return "数据太短", 400

    try:
        # 1. 读取前 2 字节：encrypted_aes_key 的长度（大端序）
        enc_key_len = struct.unpack(">H", data[:2])[0]
        print(f"encrypted AES key 长度: {enc_key_len} 字节")

        if enc_key_len < 1 or enc_key_len > 512:
            return "不合理的 encrypted key 长度", 400

        # 2. 切片提取各个部分
        offset = 2
        encrypted_aes_key = data[offset : offset + enc_key_len]
        offset += enc_key_len
        iv = data[offset : offset + 16]
        ciphertext = data[offset + 16 :]

        print(f"IV (hex): {binascii.hexlify(iv).decode('utf-8')}")
        print(f"密文长度: {len(ciphertext)} 字节")

        if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
            return "密文长度无效（不是 16 的倍数）", 400

        # 3. 用 RSA 私钥解密 AES key（使用 OAEP + SHA256，与客户端匹配）
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        print(f"解密出的 AES key 长度: {len(aes_key)} 字节")
        print(f"AES key (hex): {binascii.hexlify(aes_key).decode('utf-8')}")

        # 4. 用解出的 AES key + IV 解密密文
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = sym_padding.PKCS7(128).unpadder()  # AES block size = 128 bit
        plaintext_bytes = unpadder.update(padded_plaintext) + unpadder.finalize()

        try:
            plaintext = plaintext_bytes.decode('utf-8')
            print(f"解密成功: {plaintext}")
            return f"解密成功: {plaintext}"
        except UnicodeDecodeError:
            print("解密结果不是有效的 UTF-8")
            return "解密成功，但内容不是 UTF-8 文本", 200

    except ValueError as ve:
        # 最常见：padding 错误、长度错误、OAEP 解密失败
        print(f"解密失败（ValueError）: {str(ve)}")
        return f"解密失败: {str(ve)}", 400
    except Exception as e:
        print(f"其他异常: {str(e)}")
        return f"服务器内部错误: {str(e)}", 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5028, debug=True)