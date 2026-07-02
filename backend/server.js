const express = require('express')
const cors = require('cors')
const mysql = require('mysql2')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()
const SECRET = 'mySecretKey123' 

app.use(cors())
app.use(express.json())

// ── DATABASE CONNECTION ──────────────────────────────
const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: 'Vedika#18', // ← replace with your MySQL password
    database: 'pomodoro_app'
})

db.connect((err) => {
    if (err) {
        console.error('Database connection failed:', err.message)
        return
    }
    console.log('Connected to MySQL!')
})

// This runs before any protected route
// It reads the token, verifies it, and puts the user info on req.user
function verifyToken(req, res, next) {
    const authHeader = req.headers['authorization']
    const token = authHeader && authHeader.split(' ')[1] // get token after "Bearer "

    if (!token) return res.status(401).json({ error: 'No token provided' })

    try {
        const decoded = jwt.verify(token, SECRET)
        req.user = decoded // now req.user.id is available in every route
        next()
    } catch (err) {
        return res.status(401).json({ error: 'Invalid token' })
    }
}

// ── ROUTES ──────────────────────────────────────────

// GET all tasks
app.get('/tasks', verifyToken, (req, res) => {
    // Only return tasks belonging to the logged-in user
    db.query(
        'SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC',
        [req.user.id],
        (err, results) => {
            if (err) return res.status(500).json({ error: err.message })
            res.json(results)
        }
    )
})

// POST new task
app.post('/tasks', verifyToken, (req, res) => {
    const { text } = req.body
    if (!text) return res.status(400).json({ error: 'Text is required' })

    // Save task with the logged-in user's id
    db.query(
        'INSERT INTO tasks (text, user_id) VALUES (?, ?)',
        [text, req.user.id],
        (err, result) => {
            if (err) return res.status(500).json({ error: err.message })
            res.status(201).json({
                id: result.insertId,
                text,
                completed: false,
                time_spent: 0
            })
        }
    )
})

// PATCH update task (completed + time_spent)
app.patch('/tasks/:id', verifyToken, (req, res) => {
    const { completed, time_spent } = req.body
    db.query(
        'UPDATE tasks SET completed = ?, time_spent = ? WHERE id = ? AND user_id = ?',
        [completed, time_spent, req.params.id, req.user.id],
        (err) => {
            if (err) return res.status(500).json({ error: err.message })
            res.json({ message: 'Task updated' })
        }
    )
})
// DELETE a task
app.delete('/tasks/:id', verifyToken, (req, res) => {
    db.query(
        'DELETE FROM tasks WHERE id = ? AND user_id = ?',
        [req.params.id, req.user.id],
        (err) => {
            if (err) return res.status(500).json({ error: err.message })
            res.json({ message: 'Task deleted' })
        }
    )
})
app.post('/register', async (req, res) => {
    const { email, password } = req.body

    // Hash the password before saving
    const hashed = await bcrypt.hash(password, 10)

    db.query(
        'INSERT INTO users (email, password) VALUES (?, ?)',
        [email, hashed],
        (err, result) => {
            if (err) return res.status(400).json({ error: 'Email already exists' })
            res.status(201).json({ message: 'Account created!' })
        }
    )
})

app.post('/login', async (req, res) => {
    const { email, password } = req.body

    db.query('SELECT * FROM users WHERE email = ?', [email], async (err, results) => {
        if (err || results.length === 0) {
            return res.status(400).json({ error: 'Invalid email or password' })
        }

        const user = results[0]
        const match = await bcrypt.compare(password, user.password)

        if (!match) return res.status(400).json({ error: 'Invalid email or password' })

        // Create a token — like a keycard that proves who you are
        const token = jwt.sign({ id: user.id, email: user.email }, SECRET, { expiresIn: '7d' })

        res.json({ token, email: user.email })
    })
})

// ── START SERVER ─────────────────────────────────────
app.listen(3000, () => {
    console.log('Server running on http://localhost:3000')
})