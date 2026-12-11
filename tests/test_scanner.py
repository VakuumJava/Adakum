"""Скан исходников: попадания на уязвимые образцы, отсутствие ложных срабатываний на безопасных."""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import autofix, rules, scanner  # noqa: E402


def found(lang, text, name='f'):
    rel = name
    return {f['rule']: f for f in scanner.scan_text(rel, text, lang)}


class VulnerableTests(unittest.TestCase):
    def test_python_flask_sqli_and_cmdi(self):
        src = (
            'from flask import request\n'
            'u = request.args.get("u")\n'
            'cur.execute("SELECT * FROM users WHERE name = \'%s\'" % u)\n'
            'os.system("ping " + request.args["host"])\n'
            'subprocess.run("ls " + u, shell=True)\n'
        )
        hits = found('python', src, 'app.py')
        self.assertIn('py-sqli-concat', hits)
        self.assertEqual(hits['py-sqli-concat']['line'], 3)
        self.assertEqual(hits['py-sqli-concat']['confidence'], 'high')
        self.assertIn('py-cmdi-shell', hits)
        self.assertIn('py-cmdi-shell-true', hits)

    def test_python_fstring_sqli_and_yaml_and_debug(self):
        src = (
            'cur.execute(f"SELECT * FROM t WHERE id = {request.args[\'id\']}")\n'
            'data = yaml.load(open(p))\n'
            'app.run(host="0.0.0.0", debug=True)\n'
        )
        hits = found('python', src, 'x.py')
        self.assertIn('py-sqli-fstring', hits)
        self.assertIn('py-deser-yaml', hits)
        self.assertIn('py-debug-on', hits)

    def test_python_pickle_render_string_jwt(self):
        src = (
            'obj = pickle.loads(request.data)\n'
            'return render_template_string("Hi " + request.args["name"])\n'
            'claims = jwt.decode(tok, options={"verify_signature": False})\n'
        )
        hits = found('python', src, 'p.py')
        self.assertIn('py-deser-pickle', hits)
        self.assertIn('py-ssti-render-string', hits)
        self.assertIn('py-jwt-noverify', hits)

    def test_php_lfi_and_cmdi_and_xss(self):
        src = (
            "<?php include($_GET['page']); ?>\n"
            "<?php system('ping ' . $_GET['host']); ?>\n"
            "<?php echo $_GET['name']; ?>\n"
            "<?php $r = mysqli_query($c, \"SELECT * FROM t WHERE id = \" . $_GET['id']); ?>\n"
        )
        hits = found('php', src, 'index.php')
        self.assertIn('php-lfi-include', hits)
        self.assertIn('php-cmdi-input', hits)
        self.assertIn('php-xss-echo', hits)
        self.assertIn('php-sqli-concat', hits)

    def test_js_express_sqli_nosqli_cmdi(self):
        src = (
            'app.get("/u", (req, res) => db.query(`SELECT * FROM u WHERE id = ${req.query.id}`));\n'
            'db.collection("u").find({ name: req.body.name });\n'
            'child_process.exec("ls " + req.query.dir);\n'
            'res.send(req.query.msg);\n'
        )
        hits = found('javascript', src, 'app.js')
        self.assertIn('js-sqli-template', hits)
        self.assertIn('js-nosql-body-object', hits)
        self.assertIn('js-cmdi-exec', hits)
        self.assertIn('js-xss-send', hits)

    def test_go_java_ruby(self):
        go = 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", r.FormValue("id")))\nexec.Command("sh", "-c", cmd)\n'
        self.assertIn('go-sqli-sprintf', found('go', go))
        self.assertIn('go-cmdi-shell', found('go', go))
        java = 'stmt.executeQuery("SELECT * FROM t WHERE n = \'" + name + "\'");\nRuntime.getRuntime().exec("ls " + d);\n'
        hits = found('java', java)
        self.assertIn('java-sqli-concat', hits)
        self.assertIn('java-cmdi-runtime', hits)
        ruby = 'User.where("name = #{params[:n]}")\nMarshal.load(params[:d])\n'
        hits = found('ruby', ruby)
        self.assertIn('ruby-sqli-interp', hits)
        self.assertIn('ruby-deser', hits)

    def test_c_memory_and_format(self):
        src = (
            '#include <stdio.h>\n'
            'int main(void) {\n'
            '    char buf[64];\n'
            '    gets(buf);\n'
            '    scanf("%s", buf);\n'
            '    printf(buf);\n'
            '    strcpy(buf, input);\n'
            '    return 0;\n'
            '}\n'
        )
        hits = found('c', src, 'pwn.c')
        self.assertIn('c-gets', hits)
        self.assertIn('c-scanf-unbounded', hits)
        self.assertIn('c-printf-fmt', hits)
        self.assertIn('c-strcpy', hits)
        self.assertEqual(hits['c-printf-fmt']['vclass'], 'fmt')

    def test_secrets_and_upload(self):
        hits = found('python', 'SECRET_KEY = "s3cr3t-value-123"\nkey = "AKIA1234567890ABCDEF"\n', 'cfg.py')
        self.assertIn('secret-hardcoded', hits)
        self.assertIn('secret-aws', hits)
        php = 'move_uploaded_file($_FILES["f"]["tmp_name"], "/var/www/up/" . $_FILES["f"]["name"]);\n'
        self.assertIn('php-upload-name', found('php', php))


class SafeTwinTests(unittest.TestCase):
    """Безопасные идиомы не должны давать высоких находок."""

    def assert_clean(self, lang, text):
        bad = [f for f in scanner.scan_text('safe', text, lang) if f['severity'] in ('critical', 'high')]
        self.assertEqual(bad, [], 'ложное срабатывание: %s' % [(f['rule'], f['snippet']) for f in bad])

    def test_python_safe_idioms(self):
        self.assert_clean('python', (
            'u = request.args.get("u")\n'
            'cur.execute("SELECT * FROM users WHERE name = %s", (u,))\n'
            'subprocess.run(["ls", u], check=True)\n'
            'data = yaml.safe_load(open(p))\n'
            'claims = jwt.decode(tok, key, algorithms=["HS256"])\n'
            'token = secrets.token_urlsafe(32)\n'
            'return render_template_string("Hi {{ name }}", name=u)\n'))

    def test_php_safe_idioms(self):
        self.assert_clean('php', (
            "$stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?'); $stmt->execute([$_GET['id']]);\n"
            "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');\n"
            "if (hash_equals($known, $_POST['token'])) { echo 'ok'; }\n"))

    def test_js_and_go_and_c_safe_idioms(self):
        self.assert_clean('javascript', (
            'db.query("SELECT * FROM u WHERE id = ?", [req.query.id]);\n'
            'execFile("ls", [req.query.dir]);\n'
            'res.json({ msg: req.query.msg });\n'))
        self.assert_clean('go', 'db.Query("SELECT * FROM t WHERE id = $1", r.FormValue("id"))\n')
        self.assert_clean('c', (
            '#include <stdio.h>\nint main(void) {\n    char buf[64];\n'
            '    fgets(buf, sizeof buf, stdin);\n    printf("%s", buf);\n    return 0;\n}\n'))


class RuleQualityTests(unittest.TestCase):
    def test_rule_table_is_well_formed(self):
        ids = [r[0] for r in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)), 'повторяющиеся id правил')
        for r in rules.RULES:
            with self.subTest(rule=r[0]):
                self.assertEqual(len(r), 8)
                self.assertIn(r[2], ('critical', 'high', 'medium', 'low', 'info'))
                self.assertTrue(r[5] and r[6], 'нужны сообщение и способ исправления')
                scanner._compiled(r)

    def test_pathological_lines_finish_quickly(self):
        bad = ['a' * 20000 + "'", '(' * 5000, 'execute(' + 'x' * 30000, 'render_template_string(' + 'f"' * 5000]
        for r in rules.RULES:
            rx = scanner._compiled(r)
            for line in bad:
                t = time.time()
                rx.search(line)
                self.assertLess(time.time() - t, 0.5, r[0])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = self.dir.name

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(text)

    def test_skips_dependencies_binaries_and_minified(self):
        self.write('app.py', 'os.system("x " + request.args["a"])\n')
        self.write('node_modules/lib/bad.js', 'eval(req.query.x)\n')
        self.write('static/app.min.js', 'eval(req.query.x)\n')
        with open(os.path.join(self.root, 'blob.bin'), 'wb') as handle:
            handle.write(b'\x00\x01\x02 os.system(request.args)')
        scan = scanner.scan(self.root)
        files = {f['file'] for f in scan}
        self.assertEqual(files, {'app.py'})
        self.assertEqual(scanner.languages(self.root), {'python': 1})

    def test_sources_for_panel_respect_caps(self):
        self.write('a.py', 'x = 1\n')
        self.write('node_modules/b.js', 'y\n')
        self.write('big.php', '<?php ' + 'a' * 400000)
        names = [name for name, _ in scanner.sources(self.root)]
        self.assertIn('a.py', names)
        self.assertNotIn('node_modules/b.js', names)
        self.assertNotIn('big.php', names)

    def test_fingerprint_survives_lines_added_above(self):
        before = 'import os\n\ndef view(request):\n    os.system("ping " + request.args["h"])\n'
        after = '# new comment\nimport os\nimport sys\n\ndef view(request):\n    os.system("ping " + request.args["h"])\n'
        a = scanner.scan_text('v.py', before, 'python')
        b = scanner.scan_text('v.py', after, 'python')
        self.assertEqual([f['fingerprint'] for f in a if f['rule'] == 'py-cmdi-shell'],
                         [f['fingerprint'] for f in b if f['rule'] == 'py-cmdi-shell'])


class AutofixTests(unittest.TestCase):
    def fix(self, lang, text, rule):
        item = [f for f in scanner.scan_text('f', text, lang) if f['rule'] == rule]
        self.assertTrue(item, 'правило %s не сработало' % rule)
        item = item[0]
        name = autofix.available('.', item, text)
        self.assertIsNotNone(name, 'исправление недоступно для %s' % rule)
        result = autofix._apply(text, item['line'] - 1, autofix.TRANSFORMS[name])
        self.assertIsNotNone(result)
        again = [f for f in scanner.scan_text('f', result, lang) if f['rule'] == rule and f['line'] == item['line']]
        self.assertEqual(again, [], 'правило срабатывает на исправленном коде')
        return result

    def test_yaml_safe(self):
        out = self.fix('python', 'data = yaml.load(stream, Loader=yaml.Loader)\n', 'py-deser-yaml')
        self.assertEqual(out, 'data = yaml.safe_load(stream)\n')

    def test_debug_off(self):
        out = self.fix('python', 'app.run(host="0.0.0.0", debug=True)\n', 'py-debug-on')
        self.assertIn('debug=False', out)

    def test_shell_quote(self):
        out = self.fix('python', 'os.system(f"ping {host}")\n', 'py-cmdi-shell')
        self.assertIn('{shlex.quote(str(host))}', out)

    def test_c_gets_needs_declared_array_and_is_idempotent(self):
        text = '#include <stdio.h>\nint main(void) {\n    char buf[64];\n    gets(buf);\n    return 0;\n}\n'
        out = self.fix('c', text, 'c-gets')
        self.assertIn('fgets(buf, sizeof(buf), stdin)', out)
        no_decl = '#include <stdio.h>\nint main(void) {\n    gets(p);\n}\n'
        self.assertEqual([f for f in scanner.scan_text('f', no_decl, 'c') if f['rule'] == 'c-gets'][0]['autofix'], None)

    def test_scanf_width_and_printf_fmt(self):
        text = '#include <stdio.h>\nint main(void) {\n    char buf[64];\n    scanf("%s", buf);\n    printf(buf);\n}\n'
        out = self.fix('c', text, 'c-scanf-unbounded')
        self.assertIn('scanf("%63s", buf)', out)
        out = self.fix('c', text, 'c-printf-fmt')
        self.assertIn('printf("%s", buf)', out)

    def test_htmlspecialchars_and_unserialize(self):
        out = self.fix('php', "<?php echo $_GET['name']; ?>\n", 'php-xss-echo')
        self.assertIn("htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8')", out)
        out = self.fix('php', '$o = unserialize($data);\n', 'php-deser-unserialize')
        self.assertIn("['allowed_classes' => false]", out)

    def test_diff_contains_changed_line_only(self):
        before = 'a = 1\ndata = yaml.load(s)\nb = 2\n'
        after = autofix._apply(before, 1, autofix.TRANSFORMS['py-yaml-safe'])
        diff = autofix.unified_diff('x.py', before, after)
        self.assertIn('-data = yaml.load(s)', diff)
        self.assertIn('+data = yaml.safe_load(s)', diff)
        self.assertNotIn('-a = 1', diff)


if __name__ == '__main__':
    unittest.main()
