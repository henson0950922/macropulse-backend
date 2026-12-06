const nodemailer = require('nodemailer');
﻿require('dotenv').config();localhost:3000=
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

mongoose
  .connect(process.env.MONGODB_URI)
  .then(() => console.log('MongoDB Atlas connected'))
  .catch((err) => console.error('MongoDB connection error:', err));

const userSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    recoveryEmail: { type: String, default: '', lowercase: true, trim: true },
    resetCode: { type: String, default: '' },
    resetCodeExpires: { type: Number, default: 0 },
    profile: {
      heightCm: Number,
      weightKg: Number,
      age: Number,
      gender: String,
      goalType: String
    }
  },
  { timestamps: true }
);

const dailyLogSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    logDate: { type: String, required: true },
    foods: { type: Array, default: [] },
    workouts: { type: Array, default: [] },
    menuIndex: { type: Number, default: 0 }
  },
  { timestamps: true }
);
dailyLogSchema.index({ userId: 1, logDate: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);
const DailyLog = mongoose.model('DailyLog', dailyLogSchema);

const weightLogSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    date: { type: String, required: true },
    weight: { type: Number, required: true },
    height: { type: Number, required: true },
    bmi: { type: Number, required: true }
  },
  { timestamps: true }
);
weightLogSchema.index({ userId: 1, date: 1 }, { unique: true });
const WeightLog = mongoose.model('WeightLog', weightLogSchema);


function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: '未登入' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: '登入憑證無效或已過期' });
  }
}

app.post('/api/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: '請輸入帳號與密碼' });
    const cleanEmail = email.toLowerCase().trim();
    const exists = await User.findOne({ email: cleanEmail });
    if (exists) return res.status(409).json({ error: '此帳號已被註冊' });
    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ email: cleanEmail, passwordHash });
    res.json({ ok: true, email: user.email, message: '註冊成功，請重新輸入帳號與密碼登入' });
  } catch (err) {
    res.status(500).json({ error: '註冊失敗' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email: (email || '').toLowerCase().trim() });
    if (!user || !(await bcrypt.compare(password || '', user.passwordHash))) {
      return res.status(401).json({ error: '帳號或密碼錯誤' });
    }
    const token = jwt.sign({ userId: user._id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      email: user.email,
      recoveryEmail: user.recoveryEmail || '',
      profile: user.profile || {}
    });
  } catch (err) {
    res.status(500).json({ error: '登入失敗' });
  }
});


app.get('/api/weight-logs', authMiddleware, async (req, res) => {
  try {
    const logs = await WeightLog.find({ userId: req.user.userId }).sort({ date: 1 }).lean();
    res.json({ ok: true, logs });
  } catch (err) {
    res.status(500).json({ error: '讀取體重紀錄失敗' });
  }
});

app.post('/api/weight-logs', authMiddleware, async (req, res) => {
  try {
    const { date, weight, height } = req.body || {};
    const cleanDate = String(date || '').trim();
    const w = Number(weight);
    const h = Number(height);
    if (!/^d{4}-d{2}-d{2}$/.test(cleanDate)) {
      return res.status(400).json({ error: '日期格式需為 YYYY-MM-DD' });
    }
    if (!(w >= 20 && w <= 300) || !(h >= 100 && h <= 250)) {
      return res.status(400).json({ error: '體重或身高數值不合理' });
    }
    const bmi = +(w / Math.pow(h / 100, 2)).toFixed(1);
    const doc = await WeightLog.findOneAndUpdate(
      { userId: req.user.userId, date: cleanDate },
      { $set: { weight: +w.toFixed(1), height: +h.toFixed(1), bmi } },
      { new: true, upsert: true, setDefaultsOnInsert: true }
    );
    res.json({ ok: true, log: doc });
  } catch (err) {
    res.status(500).json({ error: '儲存體重紀錄失敗' });
  }
});

app.delete('/api/weight-logs/:date', authMiddleware, async (req, res) => {
  try {
    await WeightLog.deleteOne({ userId: req.user.userId, date: req.params.date });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: '刪除體重紀錄失敗' });
  }
});

app.post('/api/profile/bind-email', authMiddleware, async (req, res) => {
  try {
    const gmail = String(req.body.gmail || '').trim().toLowerCase();
    if (!gmail || !/^[^\s@]+@gmail\.com$/i.test(gmail)) {
      return res.status(400).json({ error: '請輸入有效的 Gmail 地址' });
    }
    const existingOwner = await User.findOne({
      recoveryEmail: gmail,
      _id: { $ne: req.user.userId }
    });
    if (existingOwner) {
      return res.status(400).json({ error: '此 Gmail 已被其他帳號綁定，請改用其他 Gmail' });
    }
    const user = await User.findByIdAndUpdate(
      req.user.userId,
      { $set: { recoveryEmail: gmail } },
      { new: true }
    );
    if (!user) {
      return res.status(404).json({ error: '找不到使用者' });
    }
    res.json({ ok: true, email: user.email, recoveryEmail: user.recoveryEmail });
  } catch (err) {
    res.status(500).json({ error: '綁定 Gmail 失敗' });
  }
});

app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const target = (req.body.identifier || '').toLowerCase().trim();
    if (!target) return res.status(400).json({ error: '請輸入帳號或已綁定的 Gmail' });
    const user = await User.findOne({
      $or: [{ email: target }, { recoveryEmail: target }]
    });
    if (!user || !user.recoveryEmail) {
      return res.status(404).json({ error: '找不到此帳號或尚未在個資頁綁定 Gmail' });
    }
    const code = String(Math.floor(100000 + Math.random() * 900000));
    user.resetCode = code;
    user.resetCodeExpires = Date.now() + 10 * 60 * 1000;
    await user.save();
    console.log(`[忘記密碼驗證碼] 帳號: ${user.email} | 寄送至 Gmail: ${user.recoveryEmail} | 驗證碼: ${code}`);
    try { await sendResetEmail(user.recoveryEmail, code); } catch (mailErr) { console.error('MAIL_ERR:', mailErr.message); }
    res.json({ ok: true, maskedGmail: user.recoveryEmail, message: '驗證碼已產生（開發階段請查看後端終端機或信箱）' });
  } catch {
    res.status(500).json({ error: '寄送驗證碼失敗' });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { identifier, code, newPassword } = req.body;
    const target = (identifier || '').toLowerCase().trim();
    if (!target || !code || !newPassword) {
      return res.status(400).json({ error: '請填寫帳號／Gmail、驗證碼與新密碼' });
    }
    const user = await User.findOne({
      $or: [{ email: target }, { recoveryEmail: target }]
    });
    if (!user || user.resetCode !== String(code).trim() || Date.now() > user.resetCodeExpires) {
      return res.status(400).json({ error: '驗證碼錯誤或已過期' });
    }
    user.passwordHash = await bcrypt.hash(newPassword, 10);
    user.resetCode = '';
    user.resetCodeExpires = 0;
    await user.save();
    res.json({ ok: true, message: '密碼已更新，請使用新密碼登入' });
  } catch {
    res.status(500).json({ error: '重設密碼失敗' });
  }
});

app.get('/api/logs', authMiddleware, async (req, res) => {
  const { from, to } = req.query;
  const filter = { userId: req.user.userId };
  if (from || to) {
    filter.logDate = {};
    if (from) filter.logDate.$gte = from;
    if (to) filter.logDate.$lte = to;
  }
  const logs = await DailyLog.find(filter).sort({ logDate: 1 });
  res.json({ logs });
});

app.put('/api/logs/:date', authMiddleware, async (req, res) => {
  const { foods = [], workouts = [], menuIndex = 0 } = req.body;
  const log = await DailyLog.findOneAndUpdate(
    { userId: req.user.userId, logDate: req.params.date },
    { $set: { foods, workouts, menuIndex } },
    { upsert: true, new: true }
  );
  res.json({ log });
});

const port = process.env.PORT || 3000;

async function sendResetEmail(toEmail, verifyCode) {
 const transporter = nodemailer.createTransport({
  host: 'smtp.gmail.com',
  port: 465,
  secure: true,
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  },
  connectionTimeout: 10000
});
  await transporter.sendMail({
    from: process.env.GMAIL_USER,
    to: toEmail,
    subject: 'MacroPulse AI 忘記密碼驗證碼',
    text: '您的重設密碼驗證碼為：' + verifyCode + '（10 分鐘內有效）'
  });
}

app.listen(port, () => console.log(`Server running on http://localhost:${port}`));

