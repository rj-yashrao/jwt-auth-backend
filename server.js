require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json());
app.use(cors());

// 1. Database Connection
const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASS,
    database: process.env.DB_NAME
});

db.connect((err) => {
    if (err) {
        console.error('Database connection failed:', err);
    } else {
        console.log('Connected to MySQL Database');
    }
});

// 2. Register Route
app.post('/register', async (req, res) => {
    const { username, password, role } = req.body;
    
    // Hash the password for security
    const hashedPassword = await bcrypt.hash(password, 10);
    
    // Default role is 'user' if not provided
    const userRole = role === 'admin' ? 'admin' : 'user'; 

    const sql = "INSERT INTO users (username, password, role) VALUES (?, ?, ?)";
    db.query(sql, [username, hashedPassword, userRole], (err, result) => {
        if (err) {
            return res.status(500).json({ error: "User already exists or DB error" });
        }
        res.json({ message: "User registered successfully!" });
    });
});

// 3. Login Route
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    const sql = "SELECT * FROM users WHERE username = ?";
    db.query(sql, [username], async (err, data) => {
        if (err) return res.status(500).json({ error: "Database error" });
        if (data.length === 0) return res.status(404).json({ error: "User not found" });

        const user = data[0];
        
        // Compare hashed password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ error: "Invalid credentials" });

        // Generate JWT Token (Contains ID and Role)
        const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1h' });

        res.json({ token, role: user.role, message: "Login successful!" });
    });
});

// 4. Middleware: Verify Token
const verifyToken = (req, res, next) => {
    const token = req.headers['authorization']; // format: "Bearer <token>"
    
    if (!token) return res.status(403).json({ error: "No token provided" });

    // Remove "Bearer " prefix
    const tokenString = token.split(" ")[1]; 

    jwt.verify(tokenString, process.env.JWT_SECRET, (err, decoded) => {
        if (err) return res.status(401).json({ error: "Unauthorized" });
        req.user = decoded; // Save decoded user info (id, role) to request
        next();
    });
};

// 5. Protected Route (Dashboard)
app.get('/dashboard', verifyToken, (req, res) => {
    res.json({ message: `Welcome ${req.user.role}! You have accessed the protected dashboard.` });
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));