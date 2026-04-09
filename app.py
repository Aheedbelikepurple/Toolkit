import os
import base64
import hashlib
import json
import math
import re

from flask import Flask, render_template, request, jsonify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/hash', methods=['POST'])
def api_hash():
    data = request.json
    text = data.get('text', '')
    algo = data.get('algo', 'SHA-256')
    try:
        if algo == 'MD5':
            result = hashlib.md5(text.encode()).hexdigest()
        elif algo == 'SHA-1':
            result = hashlib.sha1(text.encode()).hexdigest()
        elif algo == 'SHA-256':
            result = hashlib.sha256(text.encode()).hexdigest()
        elif algo == 'SHA-512':
            result = hashlib.sha512(text.encode()).hexdigest()
        else:
            return jsonify(status="error", result="Unsupported algorithm")
        return jsonify(status="success", result=result)
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/aes/encrypt', methods=['POST'])
def api_aes_encrypt():
    data = request.json
    text = data.get('text', '')
    passphrase = data.get('passphrase', '')
    if not text or not passphrase:
        return jsonify(status="error", result="Missing parameters")
    try:
        salt = os.urandom(16)
        iv = os.urandom(12)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = kdf.derive(passphrase.encode())
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(iv, text.encode(), None)
        combined = salt + iv + ciphertext
        result = base64.b64encode(combined).decode('utf-8')
        return jsonify(status="success", result=result)
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/aes/decrypt', methods=['POST'])
def api_aes_decrypt():
    data = request.json
    base64_text = data.get('text', '')
    passphrase = data.get('passphrase', '')
    if not base64_text or not passphrase:
        return jsonify(status="error", result="Missing parameters")
    try:
        combined = base64.b64decode(base64_text)
        if len(combined) < 29:
            return jsonify(status="error", result="Ciphertext is too short.")
        salt = combined[:16]
        iv = combined[16:28]
        ciphertext = combined[28:]
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = kdf.derive(passphrase.encode())
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(iv, ciphertext, None)
        return jsonify(status="success", result=plaintext.decode('utf-8'))
    except Exception as e:
        return jsonify(status="error", result="AES decryption failed. Check passphrase and ciphertext.")

def rot_char(char, shift):
    if 'A' <= char <= 'Z':
        return chr((ord(char) - 65 + shift) % 26 + 65)
    elif 'a' <= char <= 'z':
        return chr((ord(char) - 97 + shift) % 26 + 97)
    return char

@app.route('/api/caesar/<mode>', methods=['POST'])
def api_caesar(mode):
    data = request.json
    text = data.get('text', '')
    shift = int(data.get('shift', 13))
    if mode == 'decrypt':
        shift = -shift
    try:
        result = ''.join(rot_char(c, shift) for c in text)
        return jsonify(status="success", result=result)
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/vigenere/<mode>', methods=['POST'])
def api_vigenere(mode):
    data = request.json
    text = data.get('text', '')
    keyword = data.get('key', '')
    try:
        key = re.sub(r'[^A-Za-z]', '', keyword).lower()
        if not key:
            return jsonify(status="error", result="Enter a valid alphabetic keyword.")
        
        result = []
        index = 0
        for ch in text:
            if 'A' <= ch <= 'Z':
                base = 65
            elif 'a' <= ch <= 'z':
                base = 97
            else:
                result.append(ch)
                continue
                
            shift = ord(key[index % len(key)]) - 97
            index += 1
            
            delta = shift if mode == 'encrypt' else -shift
            result.append(chr((ord(ch) - base + delta) % 26 + base))
            
        return jsonify(status="success", result=''.join(result))
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/phantom/<mode>', methods=['POST'])
def api_phantom(mode):
    data = request.json
    text = data.get('text', '')
    key_str = data.get('key', '') or 'phantom'
    try:
        key_bytes = key_str.encode('utf-8')
        if not text:
            return jsonify(status="error", result="Empty input")
            
        if mode == 'encrypt':
            msg_bytes = text.encode('utf-8')
            out = bytearray(len(msg_bytes))
            for i in range(len(msg_bytes)):
                b = msg_bytes[i] ^ key_bytes[i % len(key_bytes)]
                out[i] = (b + (i % 256)) % 256
            result = base64.b64encode(out).decode('utf-8')
            return jsonify(status="success", result=result)
        else:
            try:
                msg_bytes = base64.b64decode(text)
                out = bytearray(len(msg_bytes))
                for i in range(len(msg_bytes)):
                    b = (msg_bytes[i] - (i % 256) + 256) % 256
                    out[i] = b ^ key_bytes[i % len(key_bytes)]
                return jsonify(status="success", result=out.decode('utf-8'))
            except Exception:
                return jsonify(status="error", result="Invalid Base64 input or decode error.")
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/base64/<mode>', methods=['POST'])
def api_base64(mode):
    data = request.json
    text = data.get('text', '')
    try:
        if mode == 'encode':
            result = base64.b64encode(text.encode('utf-8')).decode('utf-8')
            return jsonify(status="success", result=result)
        else:
            result = base64.b64decode(text).decode('utf-8')
            return jsonify(status="success", result=result)
    except Exception as e:
        return jsonify(status="error", result="Base64 operation failed.")

@app.route('/api/rsa/generate', methods=['POST', 'GET'])
def api_rsa_generate():
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        public_key = private_key.public_key()
        
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        return jsonify(status="success", result=pem_public + "\n" + pem_private)
    except Exception as e:
        return jsonify(status="error", result=str(e))

@app.route('/api/password/analyze', methods=['POST'])
def api_password():
    data = request.json
    password = data.get('password', '')
    
    results = []
    results.append({"text": "Contains at least 12 characters", "passed": len(password) >= 12})
    results.append({"text": "Contains uppercase letters", "passed": bool(re.search(r'[A-Z]', password))})
    results.append({"text": "Contains lowercase letters", "passed": bool(re.search(r'[a-z]', password))})
    results.append({"text": "Contains digits", "passed": bool(re.search(r'\d', password))})
    results.append({"text": "Contains special characters", "passed": bool(re.search(r'[^A-Za-z0-9]', password))})
    
    common = ['123', 'abc', 'qwerty', 'password', 'letmein', 'welcome']
    lower = password.lower()
    has_common = any(token in lower for token in common)
    results.append({"text": "Avoids common patterns", "passed": not has_common})
    
    charset_size = 0
    if re.search(r'[a-z]', password): charset_size += 26
    if re.search(r'[A-Z]', password): charset_size += 26
    if re.search(r'\d', password): charset_size += 10
    if re.search(r'[^A-Za-z0-9]', password): charset_size += 33
    
    if charset_size == 0 and len(password) > 0:
        charset_size = 1
        
    entropy = len(password) * math.log2(charset_size if charset_size > 0 else 1)
    
    combinations = (charset_size ** len(password)) if password else 0

    crack_times = {
        "online": combinations / 100.0,
        "offline": combinations / 10e9,
        "gpu": combinations / 100e9
    }
    
    return jsonify({
        "results": results,
        "entropy": max(0.0, round(entropy, 1)),
        "hasCommon": has_common,
        "combinations": float(combinations),
        "crack_times_seconds": crack_times
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)
