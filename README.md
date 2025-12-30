# Secure Steganography Service

A production-ready steganography service that allows users to hide and extract secret messages from images with optional password protection.

## 🏗️ Architecture

```
┌─────────────┐         ┌──────────────┐         ┌─────────────┐
│   Client    │ ──────> │  Node.js API │ ──────> │ Python      │
│             │         │  (Express)   │         │ FastAPI     │
│             │ <────── │              │ <────── │ Service     │
└─────────────┘         └──────────────┘         └─────────────┘
```

## 📁 Project Structure

```
steganography/
├── server/              # Node.js TypeScript API
│   ├── src/
│   │   └── index.ts     # Main API server
│   ├── package.json
│   └── tsconfig.json
│
└── stego-engine/        # Python FastAPI service
    ├── main.py          # Steganography engine
    └── requirements.txt
```

## 🚀 Quick Start

### 1. Start Python Service

```bash
cd stego-engine
pip install -r requirements.txt
python main.py
```

The Python service will run on `http://localhost:8000`

### 2. Start Node.js API

```bash
cd server
pnpm install
pnpm dev
```

The API will run on `http://localhost:3000`

## 📡 API Usage

### Hide Secret

```bash
curl -X POST http://localhost:3000/api/stego/hide \
  -F "image=@photo.jpg" \
  -F "message=This is a secret message" \
  -F "password=mysecretpassword" \
  -o encoded_image.jpg
```

### Reveal Secret

```bash
curl -X POST http://localhost:3000/api/stego/reveal \
  -F "image=@encoded_image.jpg" \
  -F "password=mysecretpassword" \
  | jq
```

## 🔐 Security Features

- **AES-GCM Encryption**: Optional password-based encryption
- **PBKDF2 Key Derivation**: 100,000 iterations
- **LSB Steganography**: Least Significant Bit encoding
- **No Persistent Storage**: All processing is ephemeral
- **File Validation**: Size limits and MIME type checking
- **Memory Safety**: Automatic buffer cleanup

## 🧪 Testing

### Test Hide & Reveal

```bash
# Hide message
curl -X POST http://localhost:3000/api/stego/hide \
  -F "image=@test.jpg" \
  -F "message=Hello World" \
  -o test_encoded.jpg

# Reveal message
curl -X POST http://localhost:3000/api/stego/reveal \
  -F "image=@test_encoded.jpg" \
  | jq -r '.message'
```

### Test with Password

```bash
# Hide with password
curl -X POST http://localhost:3000/api/stego/hide \
  -F "image=@test.jpg" \
  -F "message=Secret Message" \
  -F "password=testpass123" \
  -o test_encrypted.jpg

# Reveal with password
curl -X POST http://localhost:3000/api/stego/reveal \
  -F "image=@test_encrypted.jpg" \
  -F "password=testpass123" \
  | jq -r '.message'
```

## 🛠️ Supported Formats

- **JPEG/JPG**: Full support
- **PNG**: Full support (including alpha channel)
- **WebP**: Full support

## 📊 Technical Details

### Encoding Strategy

- Uses LSB (Least Significant Bit) steganography
- Embeds data in Red, Green, and Blue channels
- Supports alpha channel for PNG/WebP
- Preserves original image format

### Encryption

- **Algorithm**: AES-GCM (Galois/Counter Mode)
- **Key Derivation**: PBKDF2-HMAC-SHA256
- **Key Size**: 256 bits
- **Iterations**: 100,000
- **Salt**: 16 random bytes
- **Nonce**: 12 random bytes

### Message Format

```
[Salt (16 bytes)][Nonce (12 bytes)][Ciphertext][Terminator]
```

## 🐳 Docker Support (Optional)

Create `docker-compose.yml`:

```yaml
version: '3.8'

services:
  python-service:
    build: ./stego-engine
    ports:
      - "8000:8000"
  
  node-api:
    build: ./server
    ports:
      - "3000:3000"
    depends_on:
      - python-service
    environment:
      - PYTHON_SERVICE_URL=http://python-service:8000
```

## 🔍 Error Handling

- **400**: Invalid request (missing file, wrong format)
- **401**: Wrong password
- **500**: Internal server error

## 📝 License

ISC

