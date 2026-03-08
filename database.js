const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const dbPath = path.resolve(__dirname, 'videotube.db');
const db = new sqlite3.Database(dbPath, (err) => {
    if (err) {
        console.error('Error opening database', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        initializeDB();
    }
});

function initializeDB() {
    db.serialize(() => {
        // Table: Users
        db.run(`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )`);

        // Table: Videos
        db.run(`CREATE TABLE IF NOT EXISTS videos (
            id TEXT PRIMARY KEY,
            title TEXT,
            description TEXT,
            duration TEXT,
            views INTEGER DEFAULT 0,
            likes INTEGER DEFAULT 0,
            dislikes INTEGER DEFAULT 0,
            uploader TEXT,
            rating TEXT,
            isHD BOOLEAN,
            thumbnailUrl TEXT,
            embedUrl TEXT,
            category TEXT,
            createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
        )`, (err) => {
            if (!err) {
                // Ensure new columns exist for existing databases
                db.run('ALTER TABLE videos ADD COLUMN likes INTEGER DEFAULT 0', (err) => { /* ignore if exists */ });
                db.run('ALTER TABLE videos ADD COLUMN dislikes INTEGER DEFAULT 0', (err) => { /* ignore if exists */ });
                // We can't simply alter column type in SQLite easily for views, 
                // but the backend logic will handle it by casting when incrementing.
            }
        });

        // Table: Tags (Many-to-Many relation with Videos basically, but we'll store tags simply as comma separated in videos or in a separate table)
        // For simplicity requested, sticking to comma separated string in standard usage, or a mapping table.
        // Let's add a strict tags table structure
        db.run(`CREATE TABLE IF NOT EXISTS video_tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            video_id TEXT,
            tag TEXT,
            FOREIGN KEY(video_id) REFERENCES videos(id)
        )`);

        // Table: Ads
        db.run(`CREATE TABLE IF NOT EXISTS ads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            placement TEXT UNIQUE,
            script TEXT,
            isActive BOOLEAN DEFAULT 1
        )`);

        // Seed default admin
        db.get('SELECT * FROM users WHERE username = ?', ['admin'], (err, row) => {
            if (!row) {
                const salt = bcrypt.genSaltSync(10);
                const hash = bcrypt.hashSync('admin123', salt);
                db.run('INSERT INTO users (username, password) VALUES (?, ?)', ['admin', hash]);
                console.log('Seeded default admin user');
            }
        });

        // Seed default videos only if empty
        db.get('SELECT COUNT(*) as count FROM videos', [], (err, row) => {
            if (row && row.count === 0) {
                console.log('Database empty, ready for API input. Will use frontend to create initial data via Admin Dashboard.');
            }
        });

        // Seed default ad placements
        const defaultPlacements = ['header', 'sidebar', 'video_player'];
        db.get('SELECT COUNT(*) as count FROM ads', [], (err, row) => {
            if (row && row.count === 0) {
                const stmt = db.prepare('INSERT INTO ads (placement, script, isActive) VALUES (?, ?, ?)');
                defaultPlacements.forEach(placement => {
                    stmt.run([placement, '', 0]);
                });
                stmt.finalize();
                console.log('Seeded default ad placements');
            }
        });

        // Table: Site Settings (key-value store)
        db.run(`CREATE TABLE IF NOT EXISTS site_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )`);

        // Seed default site settings
        const defaultSettings = [
            ['site_name', 'XVIDEOS'],
            ['logo_url', ''],
            ['favicon_url', ''],
        ];
        defaultSettings.forEach(([key, value]) => {
            db.run('INSERT OR IGNORE INTO site_settings (key, value) VALUES (?, ?)', [key, value]);
        });
    });
}

module.exports = db;
