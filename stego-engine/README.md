# Steganography Engine

Python FastAPI service for encoding and decoding secret messages in images using LSB steganography.

## Installation

```bash
pip install -r requirements.txt
```

## Running

```bash
python main.py
# or
uvicorn main:app --host 0.0.0.0 --port 8000
```

## API Endpoints

### `POST /encode`
Encode a secret message into an image.

**Form Data:**
- `image`: Image file (JPEG, PNG, WebP)
- `message`: Secret message to hide
- `password`: (Optional) Password for encryption

**Response:** Encoded image file

### `POST /decode`
Decode a secret message from an image.

**Form Data:**
- `image`: Image file containing hidden message
- `password`: (Optional) Password if message was encrypted

**Response:**
```json
{
  "message": "extracted secret text"
}
```

## Security

- Uses AES-GCM encryption with PBKDF2 key derivation
- 100,000 iterations for key derivation
- Random salt and nonce for each encryption
- No persistent storage - all processing is ephemeral

