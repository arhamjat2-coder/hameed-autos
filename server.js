const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';

// Zaroori folders aur files auto-create karna
const dataDir = path.join(__dirname, 'data');
const uploadsDir = path.join(__dirname, 'public', 'uploads');
const productsFile = path.join(dataDir, 'products.json');
const ordersFile = path.join(dataDir, 'orders.json');

if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
if (!fs.existsSync(productsFile)) fs.writeFileSync(productsFile, '[]');
if (!fs.existsSync(ordersFile)) fs.writeFileSync(ordersFile, '[]');

app.use(express.json());
app.use(express.static('public'));

// Image upload setup
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname))
});
const upload = multer({ storage });

// Admin Password Check
function checkAuth(req, res, next) {
  const password = req.headers['x-admin-password'];
  if (password === ADMIN_PASSWORD) {
    next();
  } else {
    res.status(401).json({ error: 'Ghalat Password! Access denied.' });
  }
}

// 1. Public API: Sare products dekhne ke liye
app.get('/api/products', (req, res) => {
  const products = JSON.parse(fs.readFileSync(productsFile, 'utf8'));
  res.json(products);
});

// 2. Public API: Order place karne ke liye
app.post('/api/orders', (req, res) => {
  const orders = JSON.parse(fs.readFileSync(ordersFile, 'utf8'));
  const newOrder = {
    id: Date.now().toString(),
    ...req.body,
    status: 'Pending',
    date: new Date().toLocaleString()
  };
  orders.unshift(newOrder);
  fs.writeFileSync(ordersFile, JSON.stringify(orders, null, 2));
  res.json({ success: true, orderId: newOrder.id });
});

// 3. Admin API: Naya product add karna
app.post('/api/products', checkAuth, upload.single('image'), (req, res) => {
  const products = JSON.parse(fs.readFileSync(productsFile, 'utf8'));
  const newProduct = {
    id: Date.now().toString(),
    name: req.body.name,
    price: req.body.price,
    category: req.body.category,
    description: req.body.description,
    image: req.file ? `/uploads/${req.file.filename}` : 'https://via.placeholder.com/300x200?text=No+Image'
  };
  products.unshift(newProduct);
  fs.writeFileSync(productsFile, JSON.stringify(products, null, 2));
  res.json({ success: true, product: newProduct });
});

// 4. Admin API: Product delete karna
app.delete('/api/products/:id', checkAuth, (req, res) => {
  let products = JSON.parse(fs.readFileSync(productsFile, 'utf8'));
  products = products.filter(p => p.id !== req.params.id);
  fs.writeFileSync(productsFile, JSON.stringify(products, null, 2));
  res.json({ success: true });
});

// 5. Admin API: Sare orders dekhna
app.get('/api/orders', checkAuth, (req, res) => {
  const orders = JSON.parse(fs.readFileSync(ordersFile, 'utf8'));
  res.json(orders);
});

app.listen(PORT, () => {
  console.log(`Hameed Autos server running on http://localhost:${PORT}`);
});
