from flask import Flask, request
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import binascii  # 用于 hex 打印

app = Flask(__name__)

KEY = b'secretkey1234567'   # 16 字节（和客户端保持一致）

@app.route('/aes', methods=['POST'])
def aes_endpoint():
    combined = request.data
    print(f"收到 /aes 请求，总长度: {len(combined)} 字节")
    
    if len(combined) < 16:
        return "数据太短（缺少 IV）", 400
    
    iv = combined[:16]
    ciphertext = combined[16:]
    
    # 打印 IV（hex 格式，方便对比客户端）
    iv_hex = binascii.hexlify(iv).decode('utf-8')
    print(f"提取 IV (16 字节): {iv_hex}")
    
    print(f"提取密文长度: {len(ciphertext)} 字节")
    
    if len(ciphertext) % 16 != 0:
        return "密文长度不是 16 的倍数", 400
    
    try:
        cipher = Cipher(algorithms.AES(KEY), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
        
        print(f"解密成功: {plaintext.decode('utf-8')}")
        return f"解密成功: {plaintext.decode('utf-8')}"
    except Exception as e:
        print(f"解密失败: {str(e)}")
        return f"解密失败: {str(e)}", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5028, debug=True)