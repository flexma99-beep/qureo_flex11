require("dotenv").config();
const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const compression = require("compression");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "01030814309";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ENC_KEY_HEX = process.env.DATA_ENCRYPTION_KEY || "";
const PAYMENT_NUMBER = process.env.PAYMENT_NUMBER || "01030814309";
const TELEGRAM_URL = process.env.TELEGRAM_URL || "https://t.me/flexsolver";

if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error("Set JWT_SECRET to a random value of at least 32 characters.");
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) throw new Error("Set ADMIN_PASSWORD to a strong password (12+ characters).");
if (!/^[a-fA-F0-9]{64}$/.test(ENC_KEY_HEX)) throw new Error("DATA_ENCRYPTION_KEY must be 64 hexadecimal characters.");
const ENC_KEY = Buffer.from(ENC_KEY_HEX, "hex");

const dbPath = process.env.DATABASE_PATH || path.join(__dirname, "..", "data", "orders.db");
fs.mkdirSync(path.dirname(path.resolve(dbPath)), {recursive:true});
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  service_key TEXT NOT NULL,
  service_name TEXT NOT NULL,
  price INTEGER NOT NULL,
  student_code TEXT NOT NULL,
  student_password_enc TEXT NOT NULL,
  payer_phone TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
`);

const adminHash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
const existingAdmin = db.prepare("SELECT id FROM admins WHERE username=?").get(ADMIN_USERNAME);
if (existingAdmin) db.prepare("UPDATE admins SET password_hash=? WHERE username=?").run(adminHash, ADMIN_USERNAME);
else db.prepare("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)").run(ADMIN_USERNAME,adminHash,new Date().toISOString());

const SERVICES = {
  first_java: {name:"أولى ثانوي – Java", price:40, level:"أولى ثانوي", subject:"Java"},
  second_finance: {name:"تانية ثانوي – الثقافة المالية", price:50, level:"تانية ثانوي", subject:"الثقافة المالية"},
  second_python: {name:"تانية ثانوي – Python", price:50, level:"تانية ثانوي", subject:"Python"},
  second_java: {name:"تانية ثانوي – Java", price:50, level:"تانية ثانوي", subject:"Java"},
  tofas: {name:"حل توفاس", price:80, level:"خدمة مستقلة", subject:"توفاس"}
};

function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(text),"utf8"),cipher.final()]);
  return [iv.toString("hex"),cipher.getAuthTag().toString("hex"),encrypted.toString("hex")].join(":");
}
function decrypt(value) {
  const [ivHex,tagHex,dataHex] = value.split(":");
  const decipher = crypto.createDecipheriv("aes-256-gcm",ENC_KEY,Buffer.from(ivHex,"hex"));
  decipher.setAuthTag(Buffer.from(tagHex,"hex"));
  return Buffer.concat([decipher.update(Buffer.from(dataHex,"hex")),decipher.final()]).toString("utf8");
}
function tokenFor(admin) {
  return jwt.sign({sub:String(admin.id),username:admin.username,role:"admin"},JWT_SECRET,{expiresIn:"8h"});
}
function requireAdmin(req,res,next) {
  const header=req.headers.authorization||"";
  const token=header.startsWith("Bearer ")?header.slice(7):"";
  try {
    const payload=jwt.verify(token,JWT_SECRET);
    if(payload.role!=="admin") return res.status(403).json({error:"غير مصرح"});
    req.admin=payload; next();
  } catch { return res.status(401).json({error:"سجّل دخول الإدارة مرة أخرى"}); }
}
const createLimiter=rateLimit({windowMs:15*60*1000,max:15,standardHeaders:true,legacyHeaders:false,message:{error:"محاولات كثيرة. حاول بعد قليل."}});
app.use(helmet({contentSecurityPolicy:{directives:{
  defaultSrc:["'self'"],
  scriptSrc:["'self'"],
  styleSrc:["'self'","'unsafe-inline'","https://fonts.googleapis.com"],
  fontSrc:["'self'","https://fonts.gstatic.com","data:"],
  imgSrc:["'self'","data:"],
  connectSrc:["'self'"],
}}}));
app.use(compression());
app.use(express.json({limit:"30kb"}));
app.use(express.static(path.join(__dirname,"..","public")));

app.get("/api/config",(req,res)=>res.json({paymentNumber:PAYMENT_NUMBER,telegramUrl:TELEGRAM_URL,services:SERVICES}));
app.post("/api/orders",createLimiter,(req,res)=>{
  const {serviceKey,studentCode,studentPassword,payerPhone}=req.body||{};
  const service=SERVICES[serviceKey];
  if(!service) return res.status(400).json({error:"القسم المختار غير صحيح"});
  if(typeof studentCode!=="string"||studentCode.trim().length<3||studentCode.trim().length>100)
    return res.status(400).json({error:"اكتب كود الطالب بشكل صحيح"});
  if(typeof studentPassword!=="string"||studentPassword.length<1||studentPassword.length>200)
    return res.status(400).json({error:"اكتب كلمة مرور المنصة"});
  const phone=String(payerPhone||"").replace(/[^\d+]/g,"");
  if(phone.length<10||phone.length>15) return res.status(400).json({error:"اكتب رقم الهاتف الذي تم التحويل منه بشكل صحيح"});
  const id="FX-"+Date.now().toString(36).toUpperCase()+"-"+crypto.randomBytes(3).toString("hex").toUpperCase();
  const now=new Date().toISOString();
  db.prepare(`INSERT INTO orders(id,service_key,service_name,price,student_code,student_password_enc,payer_phone,status,created_at,updated_at)
              VALUES(?,?,?,?,?,?,?,?,?,?)`)
    .run(id,serviceKey,service.name,service.price,studentCode.trim(),encrypt(studentPassword),phone,"pending",now,now);
  res.status(201).json({ok:true,orderId:id,message:"سيتم مراجعة طلبك خلال ساعة"});
});

app.post("/api/admin/login",createLimiter,(req,res)=>{
  const {username,password}=req.body||{};
  const admin=db.prepare("SELECT * FROM admins WHERE username=?").get(String(username||"").trim());
  if(!admin||!bcrypt.compareSync(String(password||""),admin.password_hash))
    return res.status(401).json({error:"بيانات الإدارة غير صحيحة"});
  res.json({token:tokenFor(admin),username:admin.username});
});
app.get("/api/admin/orders",requireAdmin,(req,res)=>{
  const status=String(req.query.status||"all");
  let rows;
  if(["pending","reviewing","completed","rejected"].includes(status))
    rows=db.prepare("SELECT * FROM orders WHERE status=? ORDER BY created_at DESC").all(status);
  else rows=db.prepare("SELECT * FROM orders ORDER BY created_at DESC").all();
  // Credentials are encrypted at rest and are only decrypted inside the authenticated admin view.
  const orders=rows.map(o=>({...o,student_password:decrypt(o.student_password_enc)}));
  res.json({orders});
});
app.patch("/api/admin/orders/:id/status",requireAdmin,(req,res)=>{
  const allowed=["pending","reviewing","completed","rejected"];
  const status=String(req.body?.status||"");
  if(!allowed.includes(status)) return res.status(400).json({error:"حالة الطلب غير صحيحة"});
  const result=db.prepare("UPDATE orders SET status=?,updated_at=? WHERE id=?").run(status,new Date().toISOString(),req.params.id);
  if(!result.changes) return res.status(404).json({error:"الطلب غير موجود"});
  res.json({ok:true});
});
app.get("/api/admin/stats",requireAdmin,(req,res)=>{
  const total=db.prepare("SELECT COUNT(*) n FROM orders").get().n;
  const pending=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='pending'").get().n;
  const reviewing=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='reviewing'").get().n;
  const completed=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='completed'").get().n;
  res.json({total,pending,reviewing,completed});
});
app.get("/api/health",(req,res)=>res.json({ok:true}));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"..","public","index.html")));
app.listen(PORT,()=>console.log(`FLEX orders server listening on ${PORT}`));
