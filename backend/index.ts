import { Database } from "bun:sqlite";
import nodemailer from "nodemailer";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

// --- CONFIGURATION ---
const db = new Database("hotel_management.db");
db.run("PRAGMA journal_mode = WAL;");

const JWT_SECRET = "super_secret_grandhorizon_token_key_12345";

// --- DATABASE SETUP ---
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    is_verified INTEGER DEFAULT 0,
    verification_code TEXT,
    reset_code TEXT,
    reset_expiry DATETIME,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

try {
  db.run("ALTER TABLE users ADD COLUMN reset_code TEXT;");
  db.run("ALTER TABLE users ADD COLUMN reset_expiry DATETIME;");
} catch (e) {
  // Columns already exist; safe to ignore
}

db.run(`
  CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_number TEXT UNIQUE NOT NULL,
    type TEXT NOT NULL,
    price_per_night REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('Available', 'Booked', 'Maintenance'))
  )
`);

db.run(`
  CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guest_name TEXT NOT NULL,
    guest_email TEXT NOT NULL,
    room_id INTEGER NOT NULL,
    check_in_date TEXT NOT NULL,
    check_out_date TEXT NOT NULL,
    total_price REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('Active', 'CheckedOut', 'Cancelled')),
    FOREIGN KEY (room_id) REFERENCES rooms(id)
  )
`);

console.log("🗄️ SQLite Database initialized successfully.");

// --- MAILER & HELPERS ---
const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 587,
  secure: false,
  auth: {
    user: "thecrew.ke@gmail.com",
    pass: "mdob hwwm fhsp cnxg",
  },
});

function generateVerificationCode(): string {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

interface TokenPayload {
  userId: number;
  name: string;
}

function authenticateToken(req: Request): TokenPayload | null {
  const authHeader = req.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  
  const token = authHeader.split(" ")[1];
  if (!token) return null;
  
  try {
    return jwt.verify(token, JWT_SECRET) as TokenPayload;
  } catch {
    return null;
  }
}

// --- API TYPES ---
interface RegisterInput { name?: string; email?: string; password?: string; }
interface VerifyInput { email?: string; code?: string; }
interface LoginInput { email?: string; password?: string; }
interface ForgotPasswordInput { email?: string; }
interface ResetPasswordInput { email?: string; code?: string; newPassword?: string; }
interface RoomInput { room_number?: string; type?: string; price_per_night?: number; status?: 'Available' | 'Booked' | 'Maintenance'; }
interface BookingInput { guest_name?: string; guest_email?: string; room_id?: number; check_in_date?: string; check_out_date?: string; }
interface UpdateBookingInput { status?: 'Active' | 'CheckedOut' | 'Cancelled'; }

// --- SERVER ---
Bun.serve({
  port: 8000,
  async fetch(req) {
    const url = new URL(req.url);
    const method = req.method;
    const headers = {
      "Access-Control-Allow-Origin": "http://localhost:3000",
      "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json",
    };

    if (method === "OPTIONS") return new Response(null, { headers });

    // 1. REGISTER
    if (url.pathname === "/api/auth/register" && method === "POST") {
      let body: RegisterInput = {};
      try { body = (await req.json()) as RegisterInput; } catch { 
        return new Response(JSON.stringify({ error: "Invalid JSON" }), { status: 400, headers }); 
      }
      
      const { name, email, password } = body;
      if (!name || !email || !password) return new Response(JSON.stringify({ error: "Missing fields" }), { status: 400, headers });

      try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const verificationCode = generateVerificationCode();

        console.log(`\n🔑 [NEW ACCOUNT] Verification code for ${email}: ${verificationCode}\n`);

        const stmt = db.query("INSERT INTO users (name, email, password, is_verified, verification_code) VALUES (?, ?, ?, 0, ?)");
        stmt.run(name as string, email as string, hashedPassword, verificationCode);

        try {
          await transporter.sendMail({
            from: '"GrandHorizon HMS" <thecrew.ke@gmail.com>',
            to: email,
            subject: "🔒 Confirm Your New Account Registration",
            html: `<h2>Welcome, ${name}!</h2><p>Your verification code is:</p><h1>${verificationCode}</h1>`
          });
        } catch (mailErr) { console.error("Mailer Error:", mailErr); }

        return new Response(JSON.stringify({ message: "Registration successful! Check terminal or email for code." }), { status: 201, headers });
      } catch {
        return new Response(JSON.stringify({ error: "Account with this email already exists" }), { status: 400, headers });
      }
    }

    // 2. VERIFY
    if (url.pathname === "/api/auth/verify" && method === "POST") {
      let body: VerifyInput = {};
      try { body = (await req.json()) as VerifyInput; } catch { }
      const { email, code } = body;
      if (!email || !code) return new Response(JSON.stringify({ error: "Missing Email or Code" }), { status: 400, headers });

      const user = db.query("SELECT * FROM users WHERE email = ?").get(email as string) as { verification_code: string; is_verified: number } | null;
      if (!user) return new Response(JSON.stringify({ error: "Profile not found" }), { status: 404, headers });
      if (user.is_verified === 1) return new Response(JSON.stringify({ error: "Account already active" }), { status: 400, headers });
      if (user.verification_code !== code.trim()) return new Response(JSON.stringify({ error: "Invalid verification code" }), { status: 400, headers });

      db.query("UPDATE users SET is_verified = 1, verification_code = NULL WHERE email = ?").run(email as string);
      return new Response(JSON.stringify({ message: "Account verified successfully! You can log in." }), { status: 200, headers });
    }

    // 3. LOGIN
    if (url.pathname === "/api/auth/login" && method === "POST") {
      let body: LoginInput = {};
      try { body = (await req.json()) as LoginInput; } catch { }
      const { email, password } = body;
      if (!email || !password) return new Response(JSON.stringify({ error: "Missing email or password" }), { status: 400, headers });

      const user = db.query("SELECT * FROM users WHERE email = ?").get(email as string) as { id: number; name: string; password: string; is_verified: number } | null;
      if (!user) return new Response(JSON.stringify({ error: "Invalid login credentials" }), { status: 401, headers });
      if (user.is_verified === 0) return new Response(JSON.stringify({ error: "Please verify your account via email before logging in." }), { status: 403, headers });

      const isMatch = await bcrypt.compare(password, user.password);
      if (!isMatch) return new Response(JSON.stringify({ error: "Invalid login credentials" }), { status: 401, headers });

      const token = jwt.sign({ userId: user.id, name: user.name }, JWT_SECRET, { expiresIn: "24h" });
      return new Response(JSON.stringify({ message: "Logged in successfully!", token, user: { name: user.name, email } }), { status: 200, headers });
    }

    // 4. FORGOT PASSWORD
    if (url.pathname === "/api/auth/forgot-password" && method === "POST") {
      let body: ForgotPasswordInput = {};
      try { body = (await req.json()) as ForgotPasswordInput; } catch { }
      const { email } = body;
      if (!email) return new Response(JSON.stringify({ error: "Email is required" }), { status: 400, headers });

      const user = db.query("SELECT * FROM users WHERE email = ?").get(email as string) as { name: string } | null;
      if (!user) return new Response(JSON.stringify({ message: "If an account exists, a reset code has been sent." }), { status: 200, headers });

      const resetCode = generateVerificationCode();
      const expiryDate = new Date(Date.now() + 15 * 60000).toISOString(); 

      console.log(`\n🔑 [PASSWORD RESET] Reset code for ${email}: ${resetCode}\n`);

      db.query("UPDATE users SET reset_code = ?, reset_expiry = ? WHERE email = ?").run(resetCode, expiryDate, email as string);

      try {
        await transporter.sendMail({
          from: '"GrandHorizon HMS" <thecrew.ke@gmail.com>',
          to: email,
          subject: "🔑 Password Reset Request",
          html: `<h2>Password Reset</h2><h1>${resetCode}</h1>`
        });
      } catch (mailErr) { console.error("Mailer Error:", mailErr); }
      
      return new Response(JSON.stringify({ message: "If an account exists, a reset code has been sent." }), { status: 200, headers });
    }

    // 5. RESET PASSWORD
    if (url.pathname === "/api/auth/reset-password" && method === "POST") {
      let body: ResetPasswordInput = {};
      try { body = (await req.json()) as ResetPasswordInput; } catch { }
      const { email, code, newPassword } = body;
      
      if (!email || !code || !newPassword) return new Response(JSON.stringify({ error: "Missing fields" }), { status: 400, headers });

      const user = db.query("SELECT * FROM users WHERE email = ?").get(email as string) as { reset_code: string | null; reset_expiry: string | null } | null;
      if (!user || !user.reset_code) return new Response(JSON.stringify({ error: "Invalid or expired request" }), { status: 400, headers });
      if (user.reset_code !== code.trim()) return new Response(JSON.stringify({ error: "Invalid reset code" }), { status: 400, headers });
      if (user.reset_expiry && new Date() > new Date(user.reset_expiry)) return new Response(JSON.stringify({ error: "Reset code expired" }), { status: 400, headers });

      const hashedPassword = await bcrypt.hash(newPassword, 10);
      db.query("UPDATE users SET password = ?, reset_code = NULL, reset_expiry = NULL WHERE email = ?").run(hashedPassword, email as string);
      return new Response(JSON.stringify({ message: "Password reset. You can now log in." }), { status: 200, headers });
    }

    // --- SECURED ROUTES ---
    const userSession = authenticateToken(req);
    if (!userSession && (url.pathname.startsWith("/api/rooms") || url.pathname.startsWith("/api/bookings"))) {
      return new Response(JSON.stringify({ error: "Unauthorized access" }), { status: 401, headers });
    }

    // 6. ROOMS
    if (url.pathname === "/api/rooms") {
      if (method === "GET") {
        return new Response(JSON.stringify(db.query("SELECT * FROM rooms ORDER BY room_number ASC").all()), { status: 200, headers });
      }
      
      if (method === "POST") {
        let body: RoomInput = {};
        try { body = (await req.json()) as RoomInput; } catch { }
        const { room_number, type, price_per_night, status = 'Available' } = body;
        
        if (!room_number || !type || price_per_night === undefined) {
          return new Response(JSON.stringify({ error: "Missing required fields" }), { status: 400, headers });
        }
        
        try {
          db.query("INSERT INTO rooms (room_number, type, price_per_night, status) VALUES (?, ?, ?, ?)").run(room_number as string, type as string, price_per_night as number, status as string);
          return new Response(JSON.stringify({ message: "Room added successfully." }), { status: 201, headers });
        } catch { 
          return new Response(JSON.stringify({ error: "Room number conflict" }), { status: 400, headers }); 
        }
      }
    }

    // 7. BOOKINGS
    if (url.pathname === "/api/bookings") {
      if (method === "GET") {
        const data = db.query("SELECT b.*, r.room_number, r.type as room_type FROM bookings b JOIN rooms r ON b.room_id = r.id ORDER BY b.id DESC").all();
        return new Response(JSON.stringify(data), { status: 200, headers });
      }
      
      if (method === "POST") {
        let body: BookingInput = {};
        try { body = (await req.json()) as BookingInput; } catch { }
        const { guest_name, guest_email, room_id, check_in_date, check_out_date } = body;
        
        if (!guest_name || !guest_email || room_id === undefined || !check_in_date || !check_out_date) {
          return new Response(JSON.stringify({ error: "Missing parameters" }), { status: 400, headers });
        }
        
        const room = db.query("SELECT * FROM rooms WHERE id = ?").get(room_id as number) as { status: string; price_per_night: number } | null;
        if (!room || room.status !== "Available") return new Response(JSON.stringify({ error: "Room not available" }), { status: 400, headers });
        
        const checkIn = new Date(check_in_date as string).getTime();
        const checkOut = new Date(check_out_date as string).getTime();
        const days = Math.max(1, Math.ceil((checkOut - checkIn) / (1000 * 60 * 60 * 24)));
        const totalPrice = days * room.price_per_night;

        db.query("INSERT INTO bookings (guest_name, guest_email, room_id, check_in_date, check_out_date, total_price, status) VALUES (?, ?, ?, ?, ?, ?, 'Active')").run(guest_name as string, guest_email as string, room_id as number, check_in_date as string, check_out_date as string, totalPrice);
        db.query("UPDATE rooms SET status = 'Booked' WHERE id = ?").run(room_id as number);
        
        return new Response(JSON.stringify({ message: "Booking saved." }), { status: 201, headers });
      }
    }

    if (url.pathname.startsWith("/api/bookings/") && method === "PATCH") {
      const bookingId = url.pathname.split("/").pop();
      if (!bookingId) return new Response(JSON.stringify({ error: "Missing ID" }), { status: 400, headers });

      let body: UpdateBookingInput = {};
      try { body = (await req.json()) as UpdateBookingInput; } catch { }
      const targetStatus = body.status;
      if (!targetStatus) return new Response(JSON.stringify({ error: "Missing status" }), { status: 400, headers });
      
      const booking = db.query("SELECT * FROM bookings WHERE id = ?").get(bookingId as string) as { room_id: number } | null;
      if (!booking) return new Response(JSON.stringify({ error: "Booking not found" }), { status: 404, headers });

      db.query("UPDATE bookings SET status = ? WHERE id = ?").run(targetStatus as string, bookingId as string);
      
      if (targetStatus === "CheckedOut" || targetStatus === "Cancelled") {
        db.query("UPDATE rooms SET status = 'Available' WHERE id = ?").run(booking.room_id);
      }
      
      return new Response(JSON.stringify({ message: "Status updated" }), { status: 200, headers });
    }

    return new Response(JSON.stringify({ error: "Route not found" }), { status: 404, headers });
  },
});

console.log("🚀 Server running on http://localhost:8000.");