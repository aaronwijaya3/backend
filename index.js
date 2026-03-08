const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const db = require('./database');
const dotenv = require('dotenv');
const rateLimit = require('express-rate-limit');
const compression = require('compression');

dotenv.config();

const app = express();

// Enable GZIP compression
app.use(compression());

// CORS — restrict to allowed origin in production
const allowedOrigin = process.env.ALLOWED_ORIGIN || '*';
app.use(cors({
    origin: allowedOrigin === '*' ? '*' : (origin, callback) => {
        if (!origin || origin === allowedOrigin) {
            callback(null, true);
        } else {
            callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true,
}));

app.use(express.json());

// Rate limiting — only applies in production to avoid blocking development
const isDev = process.env.NODE_ENV !== 'production';

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: isDev ? 0 : 1000,     // 0 = unlimited in dev
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => isDev,          // skip entirely in dev
    message: { error: 'Too many requests, please try again later.' },
});
app.use('/api/', apiLimiter);

// Stricter rate limit for view & rate actions (anti-spam)
const interactionLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: isDev ? 0 : 60,        // 0 = unlimited in dev
    skip: () => isDev,
    message: { error: 'Too many interactions, slow down.' },
});
app.use('/api/videos/:id/view', interactionLimiter);
app.use('/api/videos/:id/rate', interactionLimiter);

// Stricter rate limit for login attempts
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: isDev ? 0 : 10,
    skip: () => isDev,
    message: { error: 'Too many login attempts, please try again after 15 minutes.' },
});
app.use('/api/auth/login', loginLimiter);

const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-videotube-key';

// Middleware to protect admin routes
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access token missing' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
}

// ==== AUTHENTICATION ====
app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        if (!user) return res.status(400).json({ error: 'Invalid credentials' });

        const validPassword = bcrypt.compareSync(password, user.password);
        if (!validPassword) return res.status(400).json({ error: 'Invalid credentials' });

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '24h' });
        res.json({ token, username: user.username });
    });
});

// ==== FILE UPLOADS ====
const multer = require('multer');
const fs = require('fs');
const path = require('path');

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir);
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, 'thumbnail-' + uniqueSuffix + path.extname(file.originalname));
    }
});
const upload = multer({ storage: storage });

// Serve static images 
// By mounting at /api/uploads, the frontend proxy setup will correctly tunnel it 
app.use('/api/uploads', express.static(uploadDir));

// Upload image endpoint
app.post('/api/upload', authenticateToken, upload.single('thumbnail'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }
    // Return the relative URL which the frontend uses to display the image
    const fileUrl = `/api/uploads/${req.file.filename}`;
    res.json({ url: fileUrl });
});

// ==== PUBLIC ENDPOINTS ====

// Get all videos with optional search and category filters
app.get('/api/videos', (req, res) => {
    const { search, category } = req.query;
    let query = 'SELECT * FROM videos';
    let params = [];
    let conditions = [];

    if (search) {
        conditions.push('(title LIKE ? OR category LIKE ? OR id LIKE ?)');
        const searchPattern = `%${search}%`;
        params.push(searchPattern, searchPattern, searchPattern);
    }

    if (category) {
        conditions.push('category = ?');
        params.push(category);
    }

    if (conditions.length > 0) {
        query += ' WHERE ' + conditions.join(' AND ');
    }

    query += ' ORDER BY createdAt DESC';

    db.all(query, params, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        // Format boolean isHD
        const formatted = rows.map(r => ({ ...r, isHD: r.isHD === 1 }));
        res.json(formatted);
    });
});

// Get single video by ID
app.get('/api/videos/:id', (req, res) => {
    db.get('SELECT * FROM videos WHERE id = ?', [req.params.id], (err, video) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!video) return res.status(404).json({ error: 'Video not found' });

        video.isHD = video.isHD === 1;

        // Fetch tags for this video
        db.all('SELECT tag FROM video_tags WHERE video_id = ?', [video.id], (err, tags) => {
            if (!err && tags) {
                video.tags = tags.map(t => t.tag);
            } else {
                video.tags = [];
            }
            res.json(video);
        });
    });
});

// Increment views for a video
app.post('/api/videos/:id/view', (req, res) => {
    // Attempting to cast views to integer and increment by 1
    const query = `
        UPDATE videos 
        SET views = CAST(COALESCE(views, '0') AS INTEGER) + 1 
        WHERE id = ?
    `;
    db.run(query, [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: 'Error updating views' });
        res.json({ success: true, message: 'View incremented' });
    });
});

// Handle like/dislike rating
app.post('/api/videos/:id/rate', (req, res) => {
    const { action } = req.body; // 'like' or 'dislike'

    if (!['like', 'dislike'].includes(action)) {
        return res.status(400).json({ error: 'Invalid action' });
    }

    const column = action === 'like' ? 'likes' : 'dislikes';
    const query = `
        UPDATE videos 
        SET ${column} = COALESCE(${column}, 0) + 1 
        WHERE id = ?
    `;

    db.run(query, [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: `Error updating ${column}` });

        // Return updated stats
        db.get('SELECT likes, dislikes FROM videos WHERE id = ?', [req.params.id], (err, row) => {
            if (err || !row) return res.status(500).json({ error: 'Error fetching updated stats' });
            res.json(row);
        });
    });
});

// Get unique categories
app.get('/api/categories', (req, res) => {
    db.all('SELECT DISTINCT category FROM videos WHERE category IS NOT NULL AND category != ""', [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows.map(r => r.category));
    });
});

// Get trending/all tags
app.get('/api/tags', (req, res) => {
    // Return top 20 most used tags
    const query = `
        SELECT tag, COUNT(*) as count 
        FROM video_tags 
        GROUP BY tag 
        ORDER BY count DESC 
        LIMIT 20
    `;
    db.all(query, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows.map(r => r.tag));
    });
});

// Get all ads
app.get('/api/ads', (req, res) => {
    db.all('SELECT * FROM ads', [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        // Format boolean isActive
        const formatted = rows.map(r => ({ ...r, isActive: r.isActive === 1 }));
        res.json(formatted);
    });
});

// Get all site settings (public)
app.get('/api/settings', (req, res) => {
    db.all('SELECT * FROM site_settings', [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        // Convert array of {key, value} to a single object for easy use
        const settings = {};
        rows.forEach(r => { settings[r.key] = r.value; });
        res.json(settings);
    });
});

// Update site settings (protected)
app.put('/api/settings', authenticateToken, (req, res) => {
    const updates = req.body; // e.g. { site_name: 'My Site', logo_url: '...' }
    const keys = Object.keys(updates);
    if (keys.length === 0) return res.status(400).json({ error: 'No settings provided' });

    const stmt = db.prepare('INSERT OR REPLACE INTO site_settings (key, value) VALUES (?, ?)');
    keys.forEach(key => {
        stmt.run([key, updates[key]]);
    });
    stmt.finalize((err) => {
        if (err) return res.status(500).json({ error: 'Error saving settings' });
        res.json({ message: 'Settings updated successfully' });
    });
});

// Change admin password (protected)
app.post('/api/auth/change-password', authenticateToken, (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
        return res.status(400).json({ error: 'Current and new password are required' });
    }
    if (newPassword.length < 6) {
        return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    db.get('SELECT * FROM users WHERE id = ?', [req.user.id], (err, user) => {
        if (err || !user) return res.status(500).json({ error: 'User not found' });

        const valid = bcrypt.compareSync(currentPassword, user.password);
        if (!valid) return res.status(400).json({ error: 'Current password is incorrect' });

        const salt = bcrypt.genSaltSync(10);
        const hash = bcrypt.hashSync(newPassword, salt);
        db.run('UPDATE users SET password = ? WHERE id = ?', [hash, req.user.id], function (err) {
            if (err) return res.status(500).json({ error: 'Error updating password' });
            res.json({ message: 'Password changed successfully' });
        });
    });
});


// ==== PROTECTED ADMIN ENDPOINTS ====

// Create Video
app.post('/api/videos', authenticateToken, (req, res) => {
    const { id, title, description, duration, views, uploader, rating, isHD, thumbnailUrl, embedUrl, category, tags } = req.body;

    if (!id || !title || !embedUrl) {
        return res.status(400).json({ error: 'ID, title, and embedUrl are required' });
    }

    const stmt = db.prepare(`
        INSERT INTO videos 
        (id, title, description, duration, views, likes, dislikes, uploader, rating, isHD, thumbnailUrl, embedUrl, category)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run([
        id, title, description || '', duration || '0:00', views || 0, 0, 0, uploader || 'Admin',
        rating || '100', isHD ? 1 : 0, thumbnailUrl || '', embedUrl, category || ''
    ], function (err) {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'Error inserting video. ID might already exist.' });
        }

        // Insert tags
        if (tags && Array.isArray(tags)) {
            const tagStmt = db.prepare('INSERT INTO video_tags (video_id, tag) VALUES (?, ?)');
            tags.forEach(t => {
                if (t.trim()) tagStmt.run([id, t.trim()]);
            });
            tagStmt.finalize();
        }

        res.status(201).json({ message: 'Video created successfully', id });
    });
    stmt.finalize();
});

// Update Ad Placement
app.put('/api/ads/:placement', authenticateToken, (req, res) => {
    const { script, isActive } = req.body;
    const { placement } = req.params;

    const query = `
        UPDATE ads SET 
        script = ?, isActive = ?
        WHERE placement = ?
    `;

    db.run(query, [
        script || '', isActive ? 1 : 0, placement
    ], function (err) {
        if (err) return res.status(500).json({ error: 'Error updating ad placement' });

        if (this.changes === 0) {
            // Also handle insert if placement didn't exist for some reason
            db.run('INSERT INTO ads (placement, script, isActive) VALUES (?, ?, ?)', [placement, script || '', isActive ? 1 : 0], function (err) {
                if (err) return res.status(500).json({ error: 'Error creating ad placement' });
                res.json({ message: 'Ad created successfully' });
            });
            return;
        }

        res.json({ message: 'Ad updated successfully' });
    });
});

// Update Video
app.put('/api/videos/:id', authenticateToken, (req, res) => {
    const videoId = req.params.id;
    const { title, description, duration, views, uploader, rating, isHD, thumbnailUrl, embedUrl, category, tags } = req.body;

    const query = `
        UPDATE videos SET 
        title = ?, description = ?, duration = ?, views = ?, uploader = ?, rating = ?, 
        isHD = ?, thumbnailUrl = ?, embedUrl = ?, category = ?
        WHERE id = ?
    `;

    db.run(query, [
        title, description, duration, views, uploader, rating,
        isHD ? 1 : 0, thumbnailUrl, embedUrl, category, videoId
    ], function (err) {
        if (err) return res.status(500).json({ error: 'Error updating video' });

        if (this.changes === 0) {
            return res.status(404).json({ error: 'Video not found' });
        }

        // Overwrite tags: delete old, insert new
        db.run('DELETE FROM video_tags WHERE video_id = ?', [videoId], (err) => {
            if (tags && Array.isArray(tags)) {
                const tagStmt = db.prepare('INSERT INTO video_tags (video_id, tag) VALUES (?, ?)');
                tags.forEach(t => {
                    if (t.trim()) tagStmt.run([videoId, t.trim()]);
                });
                tagStmt.finalize();
            }
            res.json({ message: 'Video updated successfully' });
        });
    });
});

// Delete Video
app.delete('/api/videos/:id', authenticateToken, (req, res) => {
    db.run('DELETE FROM video_tags WHERE video_id = ?', [req.params.id], (err) => {
        db.run('DELETE FROM videos WHERE id = ?', [req.params.id], function (err) {
            if (err) return res.status(500).json({ error: 'Error deleting video' });
            if (this.changes === 0) return res.status(404).json({ error: 'Video not found' });
            res.json({ message: 'Video deleted successfully' });
        });
    });
});

// robots.txt
app.get('/robots.txt', (req, res) => {
    const siteUrl = process.env.SITE_URL || 'http://localhost:5000';
    res.type('text/plain');
    res.send(`User-agent: *\nAllow: /\nDisallow: /admin/\nSitemap: ${siteUrl}/sitemap.xml\n`);
});

// sitemap.xml — dynamically generated from all videos
app.get('/sitemap.xml', (req, res) => {
    const siteUrl = process.env.SITE_URL || 'http://localhost:5000';
    const slugify = (text) => text ? text.toString().toLowerCase().trim()
        .replace(/\s+/g, '-').replace(/[^\w-]+/g, '').replace(/--+/g, '-')
        .replace(/^-+/, '').replace(/-+$/, '') : '';

    db.all('SELECT id, title, category, createdAt FROM videos ORDER BY createdAt DESC', [], (err, rows) => {
        if (err) return res.status(500).send('Error generating sitemap');

        const videoUrls = rows.map(v => {
            const cat = slugify(v.category || 'video');
            const title = slugify(v.title || 'untitled');
            const lastmod = v.createdAt ? v.createdAt.split('T')[0] : new Date().toISOString().split('T')[0];
            return `  <url>
    <loc>${siteUrl}/${cat}/${title}-${v.id}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
  </url>`;
        }).join('\n');

        const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${siteUrl}</loc>
    <changefreq>daily</changefreq>
    <priority>1.0</priority>
  </url>
${videoUrls}
</urlset>`;

        res.header('Content-Type', 'application/xml');
        res.send(xml);
    });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`Videotube API Server running on port ${PORT}`);
});
