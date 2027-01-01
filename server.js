require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const { nanoid } = require("nanoid");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET;
if (!SECRET || SECRET.length < 32) throw new Error("Set JWT_SECRET to a random string of at least 32 characters.");
const dbPath = process.env.DB_PATH || "./data/lurpro.sqlite";
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scripts (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, source TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS licenses (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 script_id TEXT REFERENCES scripts(id) ON DELETE SET NULL, key_hash TEXT NOT NULL UNIQUE,
 key_hint TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', max_devices INTEGER NOT NULL DEFAULT 1,
 expires_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS activations (
 id TEXT PRIMARY KEY, license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
 device_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(license_id, device_hash)
);
CREATE TABLE IF NOT EXISTS audit (
 id TEXT PRIMARY KEY, actor_id TEXT, action TEXT NOT NULL, detail TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);`);

const q = {
 userByEmail: db.prepare("SELECT * FROM users WHERE email=?"),
 userById: db.prepare("SELECT id,email,role,created_at FROM users WHERE id=?"),
 insertUser: db.prepare("INSERT INTO users(id,email,password_hash,role) VALUES(?,?,?,?)"),
 scripts: db.prepare("SELECT id,name,version,created_at,updated_at FROM scripts WHERE user_id=? ORDER BY updated_at DESC"),
 script: db.prepare("SELECT * FROM scripts WHERE id=? AND user_id=?"),
 insertScript: db.prepare("INSERT INTO scripts(id,user_id,name,source) VALUES(?,?,?,?)"),
 updateScript: db.prepare("UPDATE scripts SET name=?,source=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?"),
 deleteScript: db.prepare("DELETE FROM scripts WHERE id=? AND user_id=?"),
 licenses: db.prepare("SELECT l.id,l.script_id,l.key_hint,l.status,l.max_devices,l.expires_at,l.created_at,s.name AS script_name FROM licenses l LEFT JOIN scripts s ON s.id=l.script_id WHERE l.user_id=? ORDER BY l.created_at DESC"),
 license: db.prepare("SELECT * FROM licenses WHERE id=? AND user_id=?"),
 insertLicense: db.prepare("INSERT INTO licenses(id,user_id,script_id,key_hash,key_hint,max_devices,expires_at) VALUES(?,?,?,?,?,?,?)"),
 audit: db.prepare("INSERT INTO audit(id,actor_id,action,detail) VALUES(?,?,?,?)")
};
const hash = s => require("crypto").createHash("sha256").update(s).digest("hex");
function log(actor, action, detail="") { q.audit.run(nanoid(), actor || null, action, String(detail).slice(0,500)); }
function tokenFor(user) { return jwt.sign({sub:user.id,role:user.role}, SECRET, {expiresIn:"12h",issuer:"lurpro.dev"}); }
function auth(req,res,next) {
 const h=req.headers.authorization||"";
 try {
  if(!h.startsWith("Bearer ")) throw new Error();
  const t=jwt.verify(h.slice(7),SECRET,{issuer:"lurpro.dev"});
  const user=q.userById.get(t.sub); if(!user) throw new Error();
  req.user=user; next();
 } catch { res.status(401).json({error:"Authentication required"}); }
}
function admin(req,res,next) { if(req.user.role!=="admin") return res.status(403).json({error:"Admin only"}); next(); }
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors({origin:process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",") : false}));
app.use(express.json({limit:"1mb"}));
app.use("/api",rateLimit({windowMs:60_000,limit:120,standardHeaders:true,legacyHeaders:false}));
app.use(express.static(path.join(__dirname,"../public")));

app.get("/api/health",(req,res)=>res.json({ok:true,service:"lurpro.dev",version:"1.0.0"}));
app.post("/api/auth/register",rateLimit({windowMs:3600000,limit:10}),async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
 if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||password.length<10||password.length>200) return res.status(400).json({error:"Valid email and password (10+ characters) required"});
 if(q.userByEmail.get(email)) return res.status(409).json({error:"Email already registered"});
 const user={id:nanoid(),email,role:"user"};
 q.insertUser.run(user.id,email,await bcrypt.hash(password,12),"user"); log(user.id,"register");
 res.status(201).json({token:tokenFor(user),user});
});
app.post("/api/auth/login",rateLimit({windowMs:900000,limit:10}),async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
 const row=q.userByEmail.get(email);
 if(!row||!await bcrypt.compare(password,row.password_hash)) return res.status(401).json({error:"Invalid email or password"});
 const user={id:row.id,email:row.email,role:row.role}; log(user.id,"login");
 res.json({token:tokenFor(user),user});
});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));

app.get("/api/scripts",auth,(req,res)=>res.json({scripts:q.scripts.all(req.user.id)}));
app.post("/api/scripts",auth,(req,res)=>{
 const name=String(req.body.name||"").trim(),source=String(req.body.source||"");
 if(!name||name.length>100||!source.trim()||source.length>500000) return res.status(400).json({error:"Name and source (max 500 KB) required"});
 const id=nanoid(); q.insertScript.run(id,req.user.id,name,source); log(req.user.id,"script.create",id);
 res.status(201).json({id,name});
});
app.get("/api/scripts/:id",auth,(req,res)=>{
 const s=q.script.get(req.params.id,req.user.id); if(!s)return res.status(404).json({error:"Not found"});
 res.json({script:s});
});
app.put("/api/scripts/:id",auth,(req,res)=>{
 const name=String(req.body.name||"").trim(),source=String(req.body.source||"");
 if(!name||name.length>100||!source.trim()||source.length>500000)return res.status(400).json({error:"Invalid script"});
 const result=q.updateScript.run(name,source,req.params.id,req.user.id);
 if(!result.changes)return res.status(404).json({error:"Not found"});
 log(req.user.id,"script.update",req.params.id);res.json({ok:true});
});
app.delete("/api/scripts/:id",auth,(req,res)=>{
 const result=q.deleteScript.run(req.params.id,req.user.id);
 if(!result.changes)return res.status(404).json({error:"Not found"});
 log(req.user.id,"script.delete",req.params.id);res.json({ok:true});
});

// Conservative whitespace minifier only; no claim of cryptographic obfuscation.
app.post("/api/obfuscate",auth,(req,res)=>{
 const source=String(req.body.source||"");
 if(!source.trim()||source.length>500000)return res.status(400).json({error:"Source required (max 500 KB)"});
 const output=source.replace(/\r\n?/g,"\n").split("\n").map(x=>x.trimEnd()).filter((x,i,a)=>x.trim()!==""|| (i>0&&a[i-1].trim()!=="")).join("\n").trim();
 res.json({output,mode:"format-cleanup",notice:"Formatting cleanup only. Not strong obfuscation; source can still be reverse engineered."});
});

app.get("/api/licenses",auth,(req,res)=>res.json({licenses:q.licenses.all(req.user.id)}));
app.post("/api/licenses",auth,(req,res)=>{
 const scriptId=req.body.scriptId||null, maxDevices=Math.max(1,Math.min(20,Number(req.body.maxDevices)||1));
 if(scriptId&&!q.script.get(scriptId,req.user.id))return res.status(404).json({error:"Script not found"});
 const raw="LURPRO-"+nanoid(28).toUpperCase(), id=nanoid();
 q.insertLicense.run(id,req.user.id,scriptId,hash(raw),raw.slice(-6),maxDevices,req.body.expiresAt||null);
 log(req.user.id,"license.create",id);res.status(201).json({id,key:raw});
});
app.patch("/api/licenses/:id",auth,(req,res)=>{
 const l=q.license.get(req.params.id,req.user.id);if(!l)return res.status(404).json({error:"Not found"});
 const status=req.body.status;if(!["active","revoked"].includes(status))return res.status(400).json({error:"Status must be active or revoked"});
 db.prepare("UPDATE licenses SET status=? WHERE id=?").run(status,l.id);log(req.user.id,"license.status",l.id+":"+status);res.json({ok:true});
});
app.delete("/api/licenses/:id",auth,(req,res)=>{
 const l=q.license.get(req.params.id,req.user.id);if(!l)return res.status(404).json({error:"Not found"});
 db.prepare("DELETE FROM licenses WHERE id=?").run(l.id);log(req.user.id,"license.delete",l.id);res.json({ok:true});
});

// Public runtime verification. Device identifier should be generated by the client and treated as pseudonymous.
app.post("/api/license/verify",rateLimit({windowMs:60000,limit:30}), (req,res)=>{
 const key=String(req.body.key||""),device=String(req.body.deviceId||"");
 if(key.length<20||key.length>100||device.length<8||device.length>200)return res.status(400).json({valid:false,error:"Invalid request"});
 const l=db.prepare("SELECT * FROM licenses WHERE key_hash=?").get(hash(key));
 if(!l||l.status!=="active"||(l.expires_at&&Date.parse(l.expires_at)<Date.now()))return res.status(403).json({valid:false});
 const deviceHash=hash(device), existing=db.prepare("SELECT id FROM activations WHERE license_id=? AND device_hash=?").get(l.id,deviceHash);
 const count=db.prepare("SELECT COUNT(*) AS n FROM activations WHERE license_id=?").get(l.id).n;
 if(!existing&&count>=l.max_devices)return res.status(403).json({valid:false,error:"Device limit reached"});
 if(!existing)db.prepare("INSERT INTO activations(id,license_id,device_hash) VALUES(?,?,?)").run(nanoid(),l.id,deviceHash);
 res.json({valid:true,scriptId:l.script_id});
});
app.get("/raw/:id", (req,res)=>{
 const key=String(req.query.key||""),device=String(req.query.deviceId||"");
 if(!key||!device)return res.status(401).send("-- license credentials required");
 const l=db.prepare("SELECT * FROM licenses WHERE key_hash=? AND status='active'").get(hash(key));
 if(!l||(l.expires_at&&Date.parse(l.expires_at)<Date.now()))return res.status(403).send("-- license invalid");
 const dh=hash(device), activation=db.prepare("SELECT id FROM activations WHERE license_id=? AND device_hash=?").get(l.id,dh);
 const count=db.prepare("SELECT COUNT(*) AS n FROM activations WHERE license_id=?").get(l.id).n;
 if(!activation&&count>=l.max_devices)return res.status(403).send("-- device limit reached");
 if(!activation)db.prepare("INSERT INTO activations(id,license_id,device_hash) VALUES(?,?,?)").run(nanoid(),l.id,dh);
 const s=l.script_id&&db.prepare("SELECT source FROM scripts WHERE id=?").get(l.script_id);
 if(!s)return res.status(404).send("-- no script attached to this license");
 res.type("text/plain").send(s.source);
});
app.get("/api/admin/summary",auth,admin,(req,res)=>{
 res.json({users:db.prepare("SELECT COUNT(*) n FROM users").get().n,scripts:db.prepare("SELECT COUNT(*) n FROM scripts").get().n,licenses:db.prepare("SELECT COUNT(*) n FROM licenses").get().n});
});
app.get("/api/admin/users",auth,admin,(req,res)=>{
 res.json({users:db.prepare("SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 500").all()});
});
app.get("/api/admin/audit",auth,admin,(req,res)=>{
 res.json({events:db.prepare("SELECT * FROM audit ORDER BY created_at DESC LIMIT 200").all()});
});
app.use("/api",(req,res)=>res.status(404).json({error:"API route not found"}));
app.listen(PORT,()=>console.log(`lurpro.dev listening on :${PORT}`));
