package checks

import (
	"strings"
	"testing"

	"github.com/Errtu0/vulngo/internal/scanner"
)

func TestCodePatterns(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4","multer":"^1"}}`,
		// passwords
		"src/auth.js": strings.Join([]string{
			"const crypto = require('crypto')",
			"const hash = crypto.createHash('md5').update(req.body.password).digest('hex')", // 2 weak
			"if (user.password === req.body.password) { login() }",                          // 3 plaintext
			"await User.create({ email, password: req.body.password })",                     // 4 plaintext
			"const ok = await bcrypt.compare(password, user.password)",                      // safe
			"const h = await bcrypt.hash(password, 4)",                                      // 6 low cost
			"const fileHash = crypto.createHash('sha256').update(buffer).digest('hex')",     // safe: not a password
			"console.log('Invalid password for', email)",                                    // safe message
			"console.log('login', email, password)",                                         // 9 logs password
			"logger.info(`token=${accessToken}`)",                                           // 10 logs token
			"console.log('token expires', tokenExpiresAt)",                                  // safe metadata
			"console.log(req.body)",                                                         // 12 body dump in auth file
			"// const old = crypto.createHash('md5').update(password)",                      // comment
		}, "\n"),
		"api/views.py": strings.Join([]string{
			"import hashlib",
			"digest = hashlib.sha256(password.encode()).hexdigest()",           // 2 weak
			"User.objects.create(username=u, password=p)",                      // 3 plaintext (Django)
			"User.objects.create_user(username=u, password=p)",                 // safe
			"cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")",        // 5 sql
			"cursor.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))",    // safe
			"cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)", // 7 sql
			"print(f\"password is {password}\")",                               // 8 logs password
			"f = request.files['avatar']",                                      // 9 upload, no limit/type
		}, "\n"),
		"app/Http/Controllers/UserController.php": strings.Join([]string{
			"<?php",
			"$hash = md5($request->password);", // 2 weak
			"$rows = DB::select(\"SELECT * FROM users WHERE email = '$email'\");",                    // 3 sql
			"$rows = DB::select('SELECT * FROM users WHERE email = ?', [$email]);",                   // safe
			"$q = $pdo->query('SELECT * FROM orders WHERE id = ' . $_GET['id']);",                    // 5 sql
			"$request->validate(['avatar' => 'required|file', 'doc' => 'file|mimes:pdf|max:2048']);", // 6 avatar no max/type
			"User::create(['name' => $n, 'password' => $request->password]);",                        // 7 plaintext
		}, "\n"),
		"cmd/server/main.go": strings.Join([]string{
			"package main",
			"sum := sha1.Sum([]byte(password))", // 2 weak
			"rows, err := db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id))", // 3 sql
			"rows, err = db.Query(\"SELECT * FROM users WHERE id = $1\", id)",               // safe
			"hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)",            // 5 low cost
			"file, _, _ := r.FormFile(\"upload\")",                                          // 6 upload
		}, "\n"),
		"src/db.ts": strings.Join([]string{
			"const users = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`)", // 1 sql
			"const safe = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`",          // safe tagged
			"const r = await pool.query('SELECT * FROM t WHERE a = ' + a)",                       // 3 sql
		}, "\n"),
		"src/upload.js":  "const upload = multer({ dest: 'uploads/' })\n",
		"src/upload2.js": "const upload = multer({ dest: 'u/', limits: { fileSize: 5e6 }, fileFilter })\n",
		// pii
		"prisma/schema.prisma":                            "model Payment {\n  id Int @id\n  cardNumber String\n  cvv String\n  tckn String\n  bloodType String?\n}\n",
		"models/customer.py":                              "class Customer(models.Model):\n    tc_kimlik_no = models.CharField(max_length=11)\n    card_number = EncryptedCharField(max_length=19)\n",
		"database/migrations/2024_01_01_create_users.php": "<?php\n$table->string('tckn');\n$table->string('card_number');\n",
		"app/Models/User.php":                             "<?php\nprotected $casts = ['card_number' => 'encrypted'];\n",
		"src/entity.ts":                                   "@Entity()\nclass Card {\n  @Column()\n  cardNumber?: string\n}\n",
		// tests are ignored
		"tests/auth.test.js": "crypto.createHash('md5').update(password)\n",
	})
	got := byRule(runCode(t, dir, Passwords(), SQL(), Logging(), PII(), Input()))
	expect := func(rule string, want ...string) {
		t.Helper()
		loc := locations(got[rule])
		for _, w := range want {
			if !strings.Contains(" "+loc+" ", " "+w+" ") {
				t.Errorf("%s: missing %s (got %s)", rule, w, loc)
			}
		}
		if n := len(got[rule]); n != len(want) {
			t.Errorf("%s: %d finding(s), want %d: %s", rule, n, len(want), loc)
		}
	}
	expect("passwords.weak-hash", "src/auth.js:2", "api/views.py:2", "app/Http/Controllers/UserController.php:2", "cmd/server/main.go:2")
	expect("passwords.plaintext", "src/auth.js:3", "src/auth.js:4", "api/views.py:3", "app/Http/Controllers/UserController.php:7")
	expect("passwords.low-cost", "src/auth.js:6", "cmd/server/main.go:5")
	expect("sql.string-built", "api/views.py:5", "api/views.py:7", "app/Http/Controllers/UserController.php:3", "app/Http/Controllers/UserController.php:5",
		"cmd/server/main.go:3", "src/db.ts:1", "src/db.ts:3")
	expect("logging.sensitive", "src/auth.js:9", "src/auth.js:10", "src/auth.js:12", "api/views.py:8")
	expect("pii.cvv-stored", "prisma/schema.prisma:4")
	expect("pii.card-unencrypted", "prisma/schema.prisma:3", "src/entity.ts:4")
	expect("pii.id-unencrypted", "prisma/schema.prisma:5", "models/customer.py:2", "database/migrations/2024_01_01_create_users.php:2")
	expect("pii.special-category", "prisma/schema.prisma:6")
	expect("input.upload-no-limit", "api/views.py:9", "app/Http/Controllers/UserController.php:6", "cmd/server/main.go:6", "src/upload.js:1")
	expect("input.upload-no-type-check", "api/views.py:9", "app/Http/Controllers/UserController.php:6", "cmd/server/main.go:6", "src/upload.js:1")
	if v := got["input.no-validation"]; len(v) != 1 {
		t.Errorf("express reads req.body without zod/joi: %v", v)
	}
}

func TestCodeSuppressionAndSamples(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"src/a.py":         "import hashlib\nh = hashlib.md5(password.encode())  # nosec - legacy import, rehashed on login\n# vulngo:ignore\nh2 = hashlib.sha1(password.encode())\nh3 = hashlib.sha1(pwd.encode())\n",
		"examples/demo.py": "h = hashlib.md5(password.encode())\n",
		"src/rules.go":     "var d = \"A connection disables encryption (sslmode=disable, ssl: false) for the database here\"\n",
	})
	var checks []scanner.Check
	for _, c := range Code() {
		if c.ID() == "passwords" || c.ID() == "config" {
			checks = append(checks, c)
		}
	}
	got := byRule(runCode(t, dir, checks...))
	if loc := locations(got["passwords.weak-hash"]); loc != "src/a.py:5" {
		t.Errorf("only the unannotated line, not samples: %s", loc)
	}
	if len(got["config.db-tls-disabled"]) != 0 {
		t.Errorf("prose in a string is not configuration: %v", got["config.db-tls-disabled"])
	}
}
