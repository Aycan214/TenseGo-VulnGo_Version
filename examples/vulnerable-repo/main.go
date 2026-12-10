// Command vulnerable-repo writes an intentionally insecure demo project for
// vulngo's repo mode (vulngo repo DIR). It is generated instead of committed
// so that the fake keys it contains never sit in vulngo's own repository:
// they are assembled at run time and have the shape, not the value, of real
// provider keys.
//
//	go run ./examples/vulnerable-repo -out /tmp/demo-repo
//	vulngo repo /tmp/demo-repo
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	out := flag.String("out", "", "Empty or new directory to write the demo project to")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: vulnerable-repo -out DIR")
		os.Exit(2)
	}
	if entries, err := os.ReadDir(*out); err == nil && len(entries) > 0 {
		fmt.Fprintf(os.Stderr, "refusing to write into %s: the directory is not empty\n", *out)
		os.Exit(2)
	}
	if err := generate(*out); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("demo project written to %s\n", *out)
}

// Fake credentials with real provider formats, assembled at run time.
var (
	stripeKey = "sk_" + "live_" + strings.Repeat("4eC39HqLyjWDarjtT1zdp7dc", 1)
	githubTok = "gh" + "p_" + strings.Repeat("A1b2C3d4E5f6", 3)
	dbURL     = "postgres://shop_admin:" + "Wq8" + "zP3vK9mL2@" + "db.prod-shop.net:5432/shop?sslmode=disable"
)

func generate(dir string) error {
	files := map[string]string{
		".gitignore": "node_modules/\n",
		"package.json": `{
  "name": "demo-shop",
  "private": true,
  "scripts": { "start": "node src/server.js" },
  "dependencies": { "express": "4.17.1", "lodash": "4.17.15", "jsonwebtoken": "9.0.0", "multer": "1.4.5-lts.1", "cors": "2.8.5", "readline-sync-gpl": "1.0.0" }
}
`,
		"package-lock.json": `{
  "name": "demo-shop",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo-shop" },
    "node_modules/express": { "version": "4.17.1", "license": "MIT" },
    "node_modules/lodash": { "version": "4.17.15", "license": "MIT" },
    "node_modules/jsonwebtoken": { "version": "9.0.0", "license": "MIT" },
    "node_modules/multer": { "version": "1.4.5-lts.1", "license": "MIT" },
    "node_modules/cors": { "version": "2.8.5", "license": "MIT" },
    "node_modules/readline-sync-gpl": { "version": "1.0.0", "license": "GPL-3.0" }
  }
}
`,
		"src/server.js": `const express = require('express')
const cors = require('cors')
const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const multer = require('multer')
const { exec } = require('child_process')
const db = require('./db')

const app = express()
app.use(express.json())
app.use(cors({ origin: true, credentials: true }))
const upload = multer({ dest: 'uploads/' })

app.post('/api/login', async (req, res) => {
  const hash = crypto.createHash('md5').update(req.body.password).digest('hex')
  console.log('login attempt', req.body.email, req.body.password)
  const user = await db.query(` + "`SELECT * FROM users WHERE email = '${req.body.email}'`" + `)
  if (!user || user.password_hash !== hash) return res.status(401).end()
  const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET)
  res.json({ token })
})

app.get('/admin/orders', async (req, res) => {
  res.json(await db.query('SELECT * FROM orders ORDER BY id DESC LIMIT ' + req.query.limit))
})

app.post('/api/avatar', upload.single('avatar'), (req, res) => res.json({ ok: true }))

app.get('/api/thumbnail', (req, res) => {
  const file = req.query.file
  exec('convert uploads/' + file + ' -resize 200x200 thumbs/' + file, () => res.end())
})

app.get('/login/callback', (req, res) => {
  const next = req.query.next
  res.redirect(next)
})

app.get('/api/products/:id', async (req, res) => {
  try {
    res.json(await db.query('SELECT * FROM products WHERE id = $1', [req.params.id]))
  } catch (err) {
    res.status(500).json({ error: err.message, stack: err.stack })
  }
})

app.listen(3000)
`,
		"src/db.js": `const { Pool } = require('pg')
module.exports = new Pool({ connectionString: '` + dbURL + `' })
`,
		"src/payments.js": `const stripe = require('stripe')('` + stripeKey + `')
module.exports = stripe
`,
		".env.production": "NODE_ENV=production\nJWT_SECRET=x7Qp2Lm9Vz4Kw8Rt\nSMTP_PASSWORD=Mail2024!Shop\n",
		"Dockerfile": `FROM node:latest
WORKDIR /app
COPY . .
RUN npm ci
ENV JWT_SECRET=x7Qp2Lm9Vz4Kw8Rt
CMD ["npm", "start"]
`,
		"docker-compose.yml": `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: postgres
    ports:
      - "5432:5432"
  web:
    build: .
    ports:
      - "80:3000"
`,
		"prisma/schema.prisma": `model Customer {
  id         Int    @id @default(autoincrement())
  email      String @unique
  tckn       String
  cardNumber String
  cvv        String
}
`,
		"admin/requirements.txt":        "Django==3.2.0\n",
		"firestore.rules":               "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
		".github/workflows/preview.yml": "name: preview\non: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm ci && npm run build\n",
		"admin/admin_site/settings.py": `DEBUG = True
ALLOWED_HOSTS = ['*']
INSTALLED_APPS = ['django.contrib.admin']
MIDDLEWARE = ['django.middleware.common.CommonMiddleware']
`,
	}
	git := func(args ...string) error {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=vulngo demo", "-c", "user.email=demo@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		if b, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v: %s", args[0], err, b)
		}
		return nil
	}
	write := func(p, body string) error {
		abs := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			return err
		}
		return os.WriteFile(abs, []byte(body), 0o644)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_, gitErr := exec.LookPath("git")
	if gitErr == nil {
		// History: a token and a .env file are committed, then removed.
		if err := git("init", "-q"); err != nil {
			return err
		}
		if err := write("scripts/deploy.js", "const token = '"+githubTok+"'\n"); err != nil {
			return err
		}
		if err := write(".env.staging", "DATABASE_URL=postgres://staging:"+"St4g1ngPass"+"@db.staging-shop.net/shop\n"); err != nil {
			return err
		}
		if err := git("add", "-A"); err != nil {
			return err
		}
		if err := git("commit", "-q", "-m", "deploy script"); err != nil {
			return err
		}
		if err := git("rm", "-q", "scripts/deploy.js", ".env.staging"); err != nil {
			return err
		}
		if err := git("commit", "-q", "-m", "remove deploy script"); err != nil {
			return err
		}
	}
	for p, body := range files {
		if err := write(p, body); err != nil {
			return err
		}
	}
	if gitErr == nil {
		if err := git("add", "-A"); err != nil {
			return err
		}
		return git("commit", "-q", "-m", "shop")
	}
	return nil
}
