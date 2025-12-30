# Steganography API Server

Node.js/TypeScript API server for secure steganography operations.

## Installation

```bash
pnpm install
```

## Configuration

Create a `.env` file:

```env
PORT=3000
PYTHON_SERVICE_URL=http://localhost:8000
```

## Running

### Development
```bash
pnpm dev
```

### Production
```bash
pnpm build
pnpm start
```

## API Endpoints

### `POST /api/stego/hide`
Hide a secret message in an image.

**Request:**
- `image`: Image file (multipart/form-data)
- `message`: Secret message (form field)
- `password`: Optional password (form field)

**Response:** Encoded image file (download)

### `POST /api/stego/reveal`
Extract a secret message from an image.

**Request:**
- `image`: Image file (multipart/form-data)
- `password`: Optional password (form field)

**Response:**
```json
{
  "success": true,
  "message": "extracted secret text"
}
```

### `GET /health`
Health check endpoint.

## Security Features

- File size limits (10MB max)
- MIME type validation
- In-memory file processing (no disk storage)
- Automatic memory cleanup
- Secure error handling

