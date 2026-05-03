import express from 'express';
import sqlite3 from 'sqlite3';
import { open } from 'sqlite';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';

const PORT = 3000;
const JWT_SECRET = 'super-secret-skillzy-key-for-dev'; 

// We will export a startServer function to initialize our app
async function startServer() {
  const app = express();
  
  // Middleware to parse JSON bodies
  app.use(express.json());

  app.use((req, res, next) => {
    console.log(`[${req.method}] ${req.url}`);
    next();
  });

  app.get('/api/test', (req, res) => res.json({ ok: true }));
  app.post('/api/test', (req, res) => res.json({ ok: true }));

  // === DATABASE SETUP (SQLite) ===
  const dbPath = process.env.NODE_ENV === 'production' 
    ? '/tmp/database.sqlite' 
    : path.join(process.cwd(), 'database.sqlite');

  const db = await open({
    filename: dbPath,
    driver: sqlite3.Database
  });

  // Initialize Tables
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      plan TEXT NOT NULL,
      niche TEXT NOT NULL,
      style TEXT NOT NULL,
      payment_status TEXT NOT NULL,
      amount INTEGER NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users (id)
    );
  `);

  console.log('✅ SQLite Database Initialized');

  // === AUTHENTICATION MIDDLEWARE ===
  const authenticateToken = (req: any, res: any, next: any) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.status(401).json({ error: 'Access denied. No token provided.' });

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
      if (err) return res.status(403).json({ error: 'Invalid token.' });
      req.user = user;
      next();
    });
  };

  // === API ROUTES ===

  // 1. User Registration
  app.post('/api/auth/register', async (req, res) => {
    try {
      const { name, email, password } = req.body;
      
      // Check if user exists
      const existingUser = await db.get('SELECT * FROM users WHERE email = ?', [email]);
      if (existingUser) return res.status(400).json({ error: 'Email already in use' });

      // Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      // Insert new user
      const result = await db.run(
        'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
        [name, email, hashedPassword]
      );

      // Create JWT token
      const token = jwt.sign({ id: result.lastID, name, email }, JWT_SECRET, { expiresIn: '24h' });
      res.json({ token, user: { id: result.lastID, name, email } });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Server error during registration' });
    }
  });

  // 2. User Login
  app.post('/api/auth/login', async (req, res) => {
    try {
      const { email, password } = req.body;
      
      const user = await db.get('SELECT * FROM users WHERE email = ?', [email]);
      if (!user) return res.status(400).json({ error: 'Invalid credentials' });

      const validPassword = await bcrypt.compare(password, user.password);
      if (!validPassword) return res.status(400).json({ error: 'Invalid credentials' });

      const token = jwt.sign({ id: user.id, name: user.name, email: user.email }, JWT_SECRET, { expiresIn: '24h' });
      res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Server error during login' });
    }
  });

  // 3. Get Current User (to persist login state in frontend)
  app.get('/api/auth/me', authenticateToken, async (req: any, res: any) => {
    res.json({ user: req.user });
  });

  // 4. Create Order / Mock Payment
  app.post('/api/orders', authenticateToken, async (req: any, res: any) => {
    try {
      const { plan, amount, niche, style, paymentStatus } = req.body;
      
      if (paymentStatus !== 'Success') {
        return res.status(400).json({ error: 'Payment failed', status: paymentStatus });
      }

      // Save order to DB
      const result = await db.run(
        'INSERT INTO orders (user_id, plan, niche, style, payment_status, amount) VALUES (?, ?, ?, ?, ?, ?)',
        [req.user.id, plan, niche, style, paymentStatus, amount]
      );

      const orderId = result.lastID;

      // === EMAIL / NOTIFICATION MOCK ===
      // Log the Mock Email sending to Admin and User
      console.log('============================================');
      console.log('📧 MOCK EMAIL SENT!');
      console.log(`To User: ${req.user.email}`);
      console.log(`To Admin: admin@skillzy.com`);
      console.log(`Subject: Confirmation for Skillzy Plan: ${plan}`);
      console.log(`Body: Thank you ${req.user.name},`);
      console.log(`Your payment of ₹${amount} was successful.`);
      console.log(`Order ID: ${orderId}`);
      console.log('============================================');

      res.json({ 
        success: true, 
        message: 'Payment simulated and saved successfully!',
        orderId 
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Failed to process order' });
    }
  });

  // 5. Admin: Get All Orders
  app.get('/api/admin/orders', async (req, res) => {
    try {
      // In a real app we'd protect this route. For this demo, we'll just return it.
      const orders = await db.all(`
        SELECT orders.*, users.name as user_name, users.email as user_email 
        FROM orders 
        JOIN users ON orders.user_id = users.id 
        ORDER BY orders.created_at DESC
      `);
      res.json(orders);
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Failed to fetch orders' });
    }
  });

  // === VITE MIDDLEWARE ===
  // This will serve our React frontend correctly with Vite integration
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(process.cwd(), 'dist')));
    app.get('*', (req, res) => {
      res.sendFile(path.join(process.cwd(), 'dist', 'index.html'));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`🚀 Server running on http://localhost:${PORT}`);
  });
}

startServer().catch(console.error);
