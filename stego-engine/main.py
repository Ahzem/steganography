"""
Secure Steganography Service - FastAPI

Handles encoding and decoding of secret messages in images.
- PNG/WebP: Uses LSB (Least Significant Bit) steganography (more secure)
- JPEG: Uses append-after-marker technique (JPEG-safe, survives compression)

Supports optional password-based encryption using AES-GCM.
"""

from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from fastapi.responses import Response
from PIL import Image
import io
import struct
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import secrets
import os

app = FastAPI(title="Steganography Engine", version="2.0.0")

# Constants
SALT_SIZE = 16
NONCE_SIZE = 12
ITERATIONS = 100000

# Message termination marker for LSB method
TERMINATOR = b'\x00\x00\x00\x00\xFF\xFF\xFF\xFF'

# JPEG markers
JPEG_END_MARKER = b'\xff\xd9'
# Custom marker for JPEG append method (to identify our data)
JPEG_STEGO_MARKER = b'STEGO_V2:'


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive encryption key from password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # AES-256 key size
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_message(message: str, password: str) -> bytes:
    """Encrypt message using AES-GCM."""
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = derive_key(password, salt)
    
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, message.encode('utf-8'), None)
    
    # Prepend salt and nonce to ciphertext
    return salt + nonce + ciphertext


def decrypt_message(encrypted_data: bytes, password: str) -> str:
    """Decrypt message using AES-GCM."""
    if len(encrypted_data) < SALT_SIZE + NONCE_SIZE:
        raise ValueError("Invalid encrypted data format")
    
    salt = encrypted_data[:SALT_SIZE]
    nonce = encrypted_data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = encrypted_data[SALT_SIZE + NONCE_SIZE:]
    
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode('utf-8')
    except Exception as e:
        raise ValueError("Decryption failed - wrong password or corrupted data") from e


def text_to_binary(text: str) -> bytes:
    """Convert text to binary representation."""
    return text.encode('utf-8')


def binary_to_text(data: bytes) -> str:
    """Convert binary data back to text."""
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        # If decoding fails, data might be encrypted
        # Check if it looks like encrypted data (has salt + nonce structure)
        if len(data) >= SALT_SIZE + NONCE_SIZE:
            raise ValueError("Data appears to be encrypted. Please provide a password.")
        raise ValueError("Invalid data format or corrupted message.")


def encode_lsb(image: Image.Image, data: bytes) -> Image.Image:
    """
    Encode data into image using LSB (Least Significant Bit) steganography.
    Uses Red channel by default, supports alpha channel for PNG/WebP.
    """
    # Convert to RGBA if not already
    if image.mode != 'RGBA':
        image = image.convert('RGBA')
    
    pixels = list(image.getdata())
    data_bits = []
    
    # Convert data to bits
    for byte in data:
        for i in range(7, -1, -1):
            data_bits.append((byte >> i) & 1)
    
    # Add terminator bits
    for byte in TERMINATOR:
        for i in range(7, -1, -1):
            data_bits.append((byte >> i) & 1)
    
    if len(data_bits) > len(pixels) * 3:  # 3 channels (R, G, B)
        raise ValueError("Message too large for image. Use a larger image or shorter message.")
    
    # Embed bits in LSB of pixels
    data_index = 0
    new_pixels = []
    
    for pixel in pixels:
        r, g, b, a = pixel
        
        if data_index < len(data_bits):
            # Modify red channel LSB
            r = (r & 0xFE) | data_bits[data_index]
            data_index += 1
        
        if data_index < len(data_bits):
            # Modify green channel LSB
            g = (g & 0xFE) | data_bits[data_index]
            data_index += 1
        
        if data_index < len(data_bits):
            # Modify blue channel LSB
            b = (b & 0xFE) | data_bits[data_index]
            data_index += 1
        
        new_pixels.append((r, g, b, a))
    
    # Create new image with modified pixels
    encoded_image = Image.new('RGBA', image.size)
    encoded_image.putdata(new_pixels)
    
    return encoded_image


def decode_lsb(image: Image.Image) -> bytes:
    """Extract data from image using LSB steganography."""
    if image.mode != 'RGBA':
        image = image.convert('RGBA')
    
    pixels = list(image.getdata())
    data_bits = []
    
    # Extract LSB from pixels
    for pixel in pixels:
        r, g, b, _ = pixel
        data_bits.append(r & 1)
        data_bits.append(g & 1)
        data_bits.append(b & 1)
    
    # Convert bits to bytes
    data_bytes = bytearray()
    for i in range(0, len(data_bits) - (len(data_bits) % 8), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | data_bits[i + j]
        data_bytes.append(byte)
        
        # Check for terminator
        if len(data_bytes) >= len(TERMINATOR):
            if bytes(data_bytes[-len(TERMINATOR):]) == TERMINATOR:
                return bytes(data_bytes[:-len(TERMINATOR)])
    
    raise ValueError("No message found in image or message is corrupted")


# ============================================================================
# JPEG Append-After-Marker Method (JPEG-safe steganography)
# ============================================================================

def encode_jpeg_append(image_data: bytes, data: bytes) -> bytes:
    """
    Encode data by appending it after JPEG end marker (FF D9).
    This method survives JPEG compression because it doesn't modify pixel data.
    
    Format: [Original JPEG][FF D9][STEGO_V2:][Length (4 bytes)][Data][Terminator]
    """
    # Find the last JPEG end marker
    end_marker_pos = image_data.rfind(JPEG_END_MARKER)
    
    if end_marker_pos == -1:
        raise ValueError("Invalid JPEG file - no end marker found")
    
    # Keep everything up to and including the end marker
    jpeg_data = image_data[:end_marker_pos + 2]
    
    # Create payload: marker + length + data + terminator
    data_length = struct.pack('>I', len(data))  # 4 bytes, big-endian
    payload = JPEG_STEGO_MARKER + data_length + data + TERMINATOR
    
    # Append payload after JPEG end marker
    return jpeg_data + payload


def decode_jpeg_append(image_data: bytes) -> bytes:
    """
    Extract data appended after JPEG end marker.
    """
    # Find the last JPEG end marker
    end_marker_pos = image_data.rfind(JPEG_END_MARKER)
    
    if end_marker_pos == -1:
        raise ValueError("Invalid JPEG file - no end marker found")
    
    # Check if there's data after the end marker
    after_marker = image_data[end_marker_pos + 2:]
    
    if len(after_marker) == 0:
        raise ValueError("No hidden data found in JPEG")
    
    # Check for our stego marker
    if not after_marker.startswith(JPEG_STEGO_MARKER):
        raise ValueError("No hidden data found in JPEG (no stego marker)")
    
    # Remove marker and extract length
    payload = after_marker[len(JPEG_STEGO_MARKER):]
    
    if len(payload) < 4:
        raise ValueError("Invalid hidden data format")
    
    data_length = struct.unpack('>I', payload[:4])[0]
    data = payload[4:4 + data_length]
    
    if len(data) != data_length:
        raise ValueError("Hidden data is corrupted or truncated")
    
    return data


def is_jpeg(content_type: str, image_data: bytes) -> bool:
    """Check if image is JPEG based on content type and magic bytes."""
    if content_type in ["image/jpeg", "image/jpg"]:
        return True
    # Also check magic bytes
    if image_data[:2] == b'\xff\xd8':
        return True
    return False


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "ok", "service": "steganography-engine"}


@app.post("/encode")
async def encode(
    image: UploadFile = File(...),
    message: str = Form(...),
    password: str = Form(None),
):
    """
    Encode a secret message into an image.
    
    - **image**: Image file (JPEG, PNG, WebP)
    - **message**: Secret message to hide
    - **password**: Optional password for encryption
    
    Note: 
    - JPEG uses append-after-marker method (survives compression)
    - PNG/WebP use LSB steganography (more secure but requires lossless format)
    """
    try:
        # Read image
        image_data = await image.read()
        
        # Prepare message
        if password:
            encrypted_data = encrypt_message(message, password)
            data_to_encode = encrypted_data
        else:
            data_to_encode = text_to_binary(message)
        
        # Check if JPEG - use append method
        if is_jpeg(image.content_type, image_data):
            # JPEG: Use append-after-marker method (JPEG-safe)
            encoded_data = encode_jpeg_append(image_data, data_to_encode)
            
            return Response(
                content=encoded_data,
                media_type="image/jpeg",
                headers={
                    "Content-Disposition": f'attachment; filename="stego_{image.filename}"'
                }
            )
        
        # PNG/WebP: Use LSB method
        img = Image.open(io.BytesIO(image_data))
        encoded_img = encode_lsb(img, data_to_encode)
        
        # Convert back to original format
        output = io.BytesIO()
        
        if image.content_type == "image/png":
            encoded_img.save(output, format='PNG')
            media_type = "image/png"
        elif image.content_type == "image/webp":
            encoded_img.save(output, format='WEBP', lossless=True)
            media_type = "image/webp"
        else:
            # Default to PNG for unknown formats (safest)
            encoded_img.save(output, format='PNG')
            media_type = "image/png"
        
        output.seek(0)
        
        return Response(
            content=output.read(),
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="stego_{image.filename}"'
            }
        )
    
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Encoding failed: {str(e)}")


@app.post("/decode")
async def decode(
    image: UploadFile = File(...),
    password: str = Form(None),
):
    """
    Decode a secret message from an image.
    
    - **image**: Image file containing hidden message
    - **password**: Optional password if message was encrypted
    
    Note: Auto-detects the steganography method used (JPEG append or LSB)
    """
    try:
        # Read image
        image_data = await image.read()
        extracted_data = None
        method_used = None
        
        # Try JPEG append method first for JPEG files
        if is_jpeg(image.content_type, image_data):
            try:
                extracted_data = decode_jpeg_append(image_data)
                method_used = "jpeg_append"
            except ValueError:
                # No JPEG append data found, might be LSB encoded
                pass
        
        # Try LSB method if JPEG append didn't work or for non-JPEG
        if extracted_data is None:
            try:
                img = Image.open(io.BytesIO(image_data))
                extracted_data = decode_lsb(img)
                method_used = "lsb"
            except ValueError as e:
                error_msg = str(e)
                if "No message found" in error_msg:
                    raise HTTPException(
                        status_code=400,
                        detail="No hidden message found in image. Make sure the image was encoded using this service."
                    )
                raise HTTPException(status_code=400, detail=error_msg)
        
        if extracted_data is None:
            raise HTTPException(
                status_code=400,
                detail="No hidden message found in image."
            )
        
        # Decrypt if password provided
        if password:
            try:
                message = decrypt_message(extracted_data, password)
            except ValueError as e:
                raise HTTPException(status_code=401, detail="Wrong password or corrupted data")
            except Exception as e:
                raise HTTPException(status_code=401, detail="Wrong password or corrupted data")
        else:
            # Try to decode as plain text
            try:
                message = extracted_data.decode('utf-8')
            except UnicodeDecodeError:
                # Data is not valid UTF-8 - likely encrypted
                raise HTTPException(
                    status_code=400, 
                    detail="Message appears to be encrypted. Please provide the password."
                )
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Failed to decode message: {str(e)}")
        
        return {"message": message, "method": method_used}
    
    except HTTPException:
        raise
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Message appears to be encrypted. Please provide the password."
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        error_detail = str(e)
        if "utf-8" in error_detail.lower() or "codec" in error_detail.lower():
            raise HTTPException(
                status_code=400,
                detail="Message appears to be encrypted. Please provide the password."
            )
        raise HTTPException(status_code=500, detail=f"Decoding failed: {error_detail}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

