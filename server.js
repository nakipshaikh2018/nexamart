const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

if (!JWT_SECRET || !ADMIN_EMAIL || !ADMIN_PASSWORD) {
  console.error('Set JWT_SECRET, ADMIN_EMAIL and ADMIN_PASSWORD environment variables before starting.');
  process.exit(1);
}

const dataDir = path.join(__dirname, 'data');
const uploadDir = path.join(__dirname, 'public', 'uploads');
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });

const db = new Database(path.join(dataDir, 'nexamart.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'customer',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 category TEXT NOT NULL,
 description TEXT NOT NULL DEFAULT '',
 price INTEGER NOT NULL,
 stock INTEGER NOT NULL DEFAULT 0,
 image TEXT NOT NULL DEFAULT '',
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 total INTEGER NOT NULL,
 payment_method TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Pending',
 shipping_name TEXT NOT NULL,
 shipping_phone TEXT NOT NULL,
 shipping_address TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS order_items (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 order_id INTEGER NOT NULL,
 product_id INTEGER NOT NULL,
 product_name TEXT NOT NULL,
 quantity INTEGER NOT NULL,
 unit_price INTEGER NOT NULL,
 FOREIGN KEY(order_id) REFERENCES orders(id)
);
`);

const admin = db.prepare('SELECT id FROM users WHERE email = ?').get(ADMIN_EMAIL.toLowerCase());
if (!admin) {
 const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
 db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)')
   .run('NexaMart Admin', ADMIN_EMAIL.toLowerCase(), hash, 'admin');
}

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));

const storage = multer.diskStorage({
 destination: (_req, _file, cb) => cb(null, uploadDir),
 filename: (_req, file, cb) => {
   const ext = path.extname(file.originalname).toLowerCase();
   cb(null, crypto.randomUUID() + ext);
 }
});
const upload = multer({
 storage,
 limits: { fileSize: 4 * 1024 * 1024 },
 fileFilter: (_req, file, cb) => {
   if (!['image/jpeg','image/png','image/webp','image/gif'].includes(file.mimetype)) return cb(new Error('Only JPG, PNG, WEBP or GIF images are allowed'));
   cb(null, true);
 }
});

function tokenFor(user) {
 return jwt.sign({ id: user.id, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function auth(req, res, next) {
 const header = req.headers.authorization || '';
 const token = header.startsWith('Bearer ') ? header.slice(7) : '';
 try { req.user = jwt.verify(token, JWT_SECRET); next(); }
 catch { res.status(401).json({ error: 'Please login to continue.' }); }
}
function adminOnly(req, res, next) {
 if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin access required.' });
 next();
}
function cleanProduct(row) { return row; }

app.post('/api/auth/register', (req, res) => {
 const { name, email, password } = req.body || {};
 if (!name?.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || '') || typeof password !== 'string' || password.length < 8)
   return res.status(400).json({ error: 'Enter your name, a valid email and password (minimum 8 characters).' });
 try {
   const info = db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)')
     .run(name.trim().slice(0,80), email.toLowerCase(), bcrypt.hashSync(password, 12), 'customer');
   const user = { id: Number(info.lastInsertRowid), name: name.trim(), email: email.toLowerCase(), role: 'customer' };
   res.status(201).json({ token: tokenFor(user), user });
 } catch { res.status(409).json({ error: 'This email is already registered.' }); }
});
app.post('/api/auth/login', (req, res) => {
 const { email, password } = req.body || {};
 const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(email || '').toLowerCase());
 if (!user || !bcrypt.compareSync(String(password || ''), user.password_hash)) return res.status(401).json({ error: 'Email or password is incorrect.' });
 const safe = { id:user.id, name:user.name, email:user.email, role:user.role };
 res.json({ token: tokenFor(safe), user:safe });
});
app.get('/api/auth/me', auth, (req,res) => {
 const user = db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(req.user.id);
 if (!user) return res.status(401).json({error:'Account not found.'});
 res.json({user});
});

app.get('/api/products', (req,res) => {
 const { category, q } = req.query;
 let rows = db.prepare('SELECT * FROM products WHERE active=1 ORDER BY id DESC').all();
 if (category && category !== 'All') rows = rows.filter(p => p.category.toLowerCase() === String(category).toLowerCase());
 if (q) { const s=String(q).toLowerCase(); rows=rows.filter(p => (p.name+' '+p.category+' '+p.description).toLowerCase().includes(s)); }
 res.json({ products: rows });
});
app.post('/api/admin/products', auth, adminOnly, upload.single('image'), (req,res) => {
 const { name, category, description='', price, stock } = req.body;
 const p = Number(price), qty = Number(stock);
 if (!name?.trim() || !category?.trim() || !Number.isSafeInteger(p) || p < 1 || !Number.isInteger(qty) || qty < 0) {
   if (req.file) fs.unlinkSync(req.file.path);
   return res.status(400).json({error:'Enter product name, category, valid price and stock.'});
 }
 const image = req.file ? '/uploads/'+req.file.filename : '';
 const info = db.prepare('INSERT INTO products(name,category,description,price,stock,image) VALUES(?,?,?,?,?,?)')
   .run(name.trim(),category.trim(),String(description).slice(0,2000),p,qty,image);
 res.status(201).json({product:db.prepare('SELECT * FROM products WHERE id=?').get(info.lastInsertRowid)});
});
app.put('/api/admin/products/:id', auth, adminOnly, upload.single('image'), (req,res) => {
 const old = db.prepare('SELECT * FROM products WHERE id=?').get(req.params.id);
 if (!old) return res.status(404).json({error:'Product not found.'});
 const {name,category,description='',price,stock} = req.body;
 const p=Number(price), qty=Number(stock);
 if (!name?.trim() || !category?.trim() || !Number.isSafeInteger(p) || p<1 || !Number.isInteger(qty) || qty<0) return res.status(400).json({error:'Invalid product details.'});
 const image=req.file?'/uploads/'+req.file.filename:old.image;
 db.prepare('UPDATE products SET name=?,category=?,description=?,price=?,stock=?,image=? WHERE id=?')
   .run(name.trim(),category.trim(),String(description).slice(0,2000),p,qty,image,old.id);
 res.json({product:db.prepare('SELECT * FROM products WHERE id=?').get(old.id)});
});
app.delete('/api/admin/products/:id', auth, adminOnly, (req,res) => {
 const info=db.prepare('UPDATE products SET active=0 WHERE id=?').run(req.params.id);
 if (!info.changes) return res.status(404).json({error:'Product not found.'});
 res.json({success:true});
});
app.get('/api/admin/orders', auth, adminOnly, (req,res) => {
 const orders=db.prepare(`SELECT o.*,u.email FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC`).all();
 const items=db.prepare('SELECT * FROM order_items WHERE order_id=?');
 res.json({orders:orders.map(o=>({...o,items:items.all(o.id)}))});
});
app.patch('/api/admin/orders/:id', auth, adminOnly, (req,res) => {
 const allowed=['Pending','Confirmed','Shipped','Delivered','Cancelled'];
 if (!allowed.includes(req.body.status)) return res.status(400).json({error:'Invalid order status.'});
 const info=db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,req.params.id);
 if (!info.changes) return res.status(404).json({error:'Order not found.'});
 res.json({success:true});
});

app.post('/api/orders', auth, (req,res) => {
 const {items, paymentMethod, shippingName, shippingPhone, shippingAddress}=req.body||{};
 if (!Array.isArray(items)||!items.length||items.length>30||!shippingName?.trim()||!shippingPhone?.trim()||!shippingAddress?.trim())
   return res.status(400).json({error:'Add products and complete shipping details.'});
 if (paymentMethod !== 'COD') return res.status(400).json({error:'Online payment is not configured yet. Choose Cash on Delivery.'});
 const create = db.transaction(() => {
   let total=0, lines=[];
   for (const item of items) {
     const id=Number(item.productId), qty=Number(item.quantity);
     if (!Number.isInteger(qty)||qty<1||qty>20) throw new Error('Invalid item quantity.');
     const product=db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(id);
     if (!product || product.stock<qty) throw new Error('A product is unavailable or has insufficient stock: '+(product?.name||'unknown'));
     total += product.price*qty; lines.push({product,qty});
   }
   const order=db.prepare('INSERT INTO orders(user_id,total,payment_method,shipping_name,shipping_phone,shipping_address) VALUES(?,?,?,?,?,?)')
     .run(req.user.id,total,'COD',shippingName.trim(),shippingPhone.trim(),shippingAddress.trim());
   for(const line of lines){
     db.prepare('INSERT INTO order_items(order_id,product_id,product_name,quantity,unit_price) VALUES(?,?,?,?,?)')
       .run(order.lastInsertRowid,line.product.id,line.product.name,line.qty,line.product.price);
     db.prepare('UPDATE products SET stock=stock-? WHERE id=?').run(line.qty,line.product.id);
   }
   return Number(order.lastInsertRowid);
 });
 try { const id=create(); res.status(201).json({success:true,orderId:id,message:'Order placed successfully. Pay cash on delivery.'}); }
 catch(e){res.status(400).json({error:e.message});}
});
app.get('/api/orders/mine', auth, (req,res) => {
 const orders=db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC').all(req.user.id);
 const items=db.prepare('SELECT * FROM order_items WHERE order_id=?');
 res.json({orders:orders.map(o=>({...o,items:items.all(o.id)}))});
});

app.use((err,req,res,next)=>{
 console.error(err.message);
 res.status(400).json({error:err.message||'Request failed.'});
});
app.listen(PORT,()=>console.log(`NexaMart running at http://localhost:${PORT}`));
