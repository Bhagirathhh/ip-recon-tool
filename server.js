const express = require('express');
const path = require('path');
const lookupRouter = require('./routes/lookup');

const app = express();

app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', lookupRouter);

// Basic safety net so a bad lookup never crashes the server
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`IP Recon Tool running → http://localhost:${PORT}`);
});
