"""
加密相关关键字库
用于扫描JS代码中的加密函数
"""

# ==================== 加密算法关键字 ====================

# 对称加密
SYMMETRIC_KEYWORDS = {
    "AES": ["AES", "aes", "CryptoJS.AES", "crypto.aes", "createCipher", "createDecipher"],
    "DES": ["DES", "des", "CryptoJS.DES", "createCipheriv", "createDecipheriv"],
    "RC4": ["RC4", "rc4", "CryptoJS.RC4", "arc4"],
    "ChaCha20": ["chacha20", "ChaCha20", "ChaCha"],
}

# 非对称加密
ASYMMETRIC_KEYWORDS = {
    "RSA": ["RSA", "rsa", "generateKeyPair", "importKey", "encrypt", "decrypt"],
    "ECDH": ["ECDH", "ecdh", "generateKey", "deriveKey"],
}

# 哈希算法
HASH_KEYWORDS = {
    "MD5": ["md5", "MD5", "CryptoJS.MD5", "createHash"],
    "SHA1": ["sha1", "SHA1", "SHA-1", "createHash('sha1')"],
    "SHA256": ["sha256", "SHA256", "SHA-256", "CryptoJS.SHA256"],
    "SHA512": ["sha512", "SHA512", "SHA-512", "CryptoJS.SHA512"],
}

# 消息认证码
HMAC_KEYWORDS = {
    "HMAC": ["hmac", "HMAC", "CryptoJS.HmacSHA256", "CryptoJS.HmacSHA1", "createHmac"],
    "PBKDF2": ["pbkdf2", "PBKDF2", "CryptoJS.PBKDF2", "pbkdf2Sync"],
}

# 编码/解码
ENCODING_KEYWORDS = {
    "Base64": ["base64", "Base64", "btoa", "atob", "fromCharCode", "encodeBase64"],
    "UTF": ["utf8", "UTF", "encodeURIComponent", "TextEncoder"],
    "Hex": ["hex", "Hex", "toString(16)", "fromHex"],
}

# 签名
SIGNATURE_KEYWORDS = {
    "Sign": ["sign", "Sign", "createSign", "SignBlob"],
    "Verify": ["verify", "Verify", "createVerify", "verifySign"],
}

# ==================== 加密相关函数名 ====================

ENCRYPTION_FUNC_NAMES = [
    "encrypt", "decrypt", "cipher", "decipher",
    "sign", "unsign", "verify",
    "hash", "md5", "sha1", "sha256", "sha512",
    "encode", "decode", "encodeURI", "decodeURI",
    "btoa", "atob",
    "signRequest", "generateSignature", "createSignature",
    "getSign", "makeSign", "calcSign",
    "getSignKey", "generateKey",
    "getToken", "getTicket",
    "rsaEncrypt", "rsaDecrypt", "aesEncrypt", "aesDecrypt",
    "encryptPassword", "encryptData", "encryptParams",
    "crypto", "CryptoJS",
]

# ==================== 常见的加密位置标识 ====================

PATTERN_INDICATORS = [
    # URL中的加密相关路径
    "encrypt", "cipher", "crypto", "security", "auth/api",
    # 参数名
    "sign", "token", "nonce", "timestamp", "salt", "iv", "key",
    "encrypted", "checksum", "hash",
    # 常见的加密参数值模式
    "password", "pwd", "passwd", "secret",
]

# ==================== 标准库黑名单（排除） ====================

EXCLUDE_PATTERNS = [
    # JavaScript标准库
    "node_modules", "babel", "webpack", "core-js",
    "lodash", "underscore", "moment", "dayjs",
    "react", "vue", "angular", "jquery",
    # 常见的第三方库
    "sdk.js", "analytics", "tracking", "monitor",
    "sentry", "mixpanel", "segment",
    # 字体和资源
    ".woff", ".woff2", ".ttf", ".eot", ".svg",
    ".png", ".jpg", ".ico",
]

# ==================== 加密相关的对象/类名 ====================

CRYPTO_OBJECTS = [
    "CryptoJS", "NodeRSA", "jsrsasign", "cryptico",
    "window.crypto", "msCrypto", "crypto.subtle",
    "SubtleCrypto", "CryptoKey",
]

def get_all_keywords() -> dict:
    """获取所有关键字分类"""
    return {
        "symmetric": SYMMETRIC_KEYWORDS,
        "asymmetric": ASYMMETRIC_KEYWORDS,
        "hash": HASH_KEYWORDS,
        "hmac": HMAC_KEYWORDS,
        "encoding": ENCODING_KEYWORDS,
        "signature": SIGNATURE_KEYWORDS,
    }

def get_all_func_names() -> list:
    """获取所有加密函数名"""
    return ENCRYPTION_FUNC_NAMES

def is_likely_encryption_file(filename: str) -> bool:
    """判断文件是否可能是加密相关文件"""
    filename_lower = filename.lower()
    
    # 排除标准库
    for pattern in EXCLUDE_PATTERNS:
        if pattern in filename_lower:
            return False
    
    # 包含加密关键字
    keywords = ENCRYPTION_FUNC_NAMES + list(PATTERN_INDICATORS)
    for keyword in keywords:
        if keyword in filename_lower:
            return True
    
    return False
