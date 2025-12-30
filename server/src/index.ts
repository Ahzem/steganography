import express, { type Request, type Response, type NextFunction } from 'express';
import multer from 'multer';
import axios, { type AxiosError } from 'axios';
import { z } from 'zod';
import dotenv from 'dotenv';
import FormData from 'form-data';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;
const PYTHON_SERVICE_URL = process.env.PYTHON_SERVICE_URL || 'http://localhost:8000';

// Configure multer for in-memory file storage
const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: {
    fileSize: 10 * 1024 * 1024, // 10MB max
  },
  fileFilter: (_req: express.Request, file: Express.Multer.File, cb: multer.FileFilterCallback) => {
    const allowedMimes = ['image/jpeg', 'image/jpg', 'image/png', 'image/webp'];
    if (allowedMimes.includes(file.mimetype)) {
      cb(null, true);
      } else {
        cb(new Error('Invalid file type. Only JPEG, PNG, and WebP are allowed.') as any);
      }
  },
});

// Validation schemas
const hideSecretSchema = z.object({
  message: z.string().min(1).max(10000),
  password: z.string().optional(),
});

const revealSecretSchema = z.object({
  password: z.string().optional(),
});

// Error handling middleware
const errorHandler = (
  err: Error,
  _req: Request,
  res: Response,
  _next: NextFunction
) => {
  console.error('Error:', err.message);
  
      if (err instanceof multer.MulterError) {
        if ((err as multer.MulterError).code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({
        success: false,
        error: 'File too large. Maximum size is 10MB.',
      });
    }
  }
  
  res.status(500).json({
    success: false,
    error: 'Internal server error',
  });
};

// Health check
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'steganography-api' });
});

// Hide secret in image
app.post(
  '/api/stego/hide',
  upload.single('image'),
  async (req, res, next) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          success: false,
          error: 'No image file provided',
        });
      }

      // Validate request body
      const body = hideSecretSchema.parse({
        message: req.body.message,
        password: req.body.password,
      });

      // Create form data for Python service
      const formData = new FormData();
      formData.append('image', req.file.buffer, {
        filename: req.file.originalname,
        contentType: req.file.mimetype,
      });
      formData.append('message', body.message);
      if (body.password) {
        formData.append('password', body.password);
      }

      // Forward to Python service
      const response = await axios.post(
        `${PYTHON_SERVICE_URL}/encode`,
        formData,
        {
          headers: {
            ...formData.getHeaders(),
          },
          responseType: 'arraybuffer',
        }
      );

      // Clean up memory
      req.file.buffer.fill(0);

      // Return image
      res.setHeader('Content-Type', req.file.mimetype);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="stego_${req.file.originalname}"`
      );
      res.send(Buffer.from(response.data));
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({
          success: false,
          error: 'Invalid request data',
          details: error.errors,
        });
      }

      if (axios.isAxiosError(error)) {
        const axiosError = error as AxiosError<{ detail?: string }>;
        return res.status(500).json({
          success: false,
          error: axiosError.response?.data?.detail || 'Python service error',
        });
      }

      next(error as Error);
    }
  }
);

// Reveal secret from image
app.post(
  '/api/stego/reveal',
  upload.single('image'),
  async (req, res, next) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          success: false,
          error: 'No image file provided',
        });
      }

      // Validate request body
      const body = revealSecretSchema.parse({
        password: req.body.password,
      });

      // Create form data for Python service
      const formData = new FormData();
      formData.append('image', req.file.buffer, {
        filename: req.file.originalname,
        contentType: req.file.mimetype,
      });
      if (body.password) {
        formData.append('password', body.password);
      }

      // Forward to Python service
      const response = await axios.post<{ message: string }>(
        `${PYTHON_SERVICE_URL}/decode`,
        formData,
        {
          headers: {
            ...formData.getHeaders(),
          },
        }
      );

      // Clean up memory
      req.file.buffer.fill(0);

      // Return extracted message
      res.json({
        success: true,
        message: response.data.message,
      });
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({
          success: false,
          error: 'Invalid request data',
          details: error.errors,
        });
      }

      if (axios.isAxiosError(error)) {
        const axiosError = error as AxiosError<{ detail?: string }>;
        const status = axiosError.response?.status || 500;
        return res.status(status).json({
          success: false,
          error: axiosError.response?.data?.detail || 'Failed to extract message',
        });
      }

      next(error as Error);
    }
  }
);

app.use(errorHandler);

app.listen(PORT, () => {
  console.log(`🚀 Steganography API server running on port ${PORT}`);
  console.log(`📡 Python service URL: ${PYTHON_SERVICE_URL}`);
});
