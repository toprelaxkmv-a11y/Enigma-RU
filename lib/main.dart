import 'dart:convert';
import 'dart:math';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await Supabase.initialize(
    url: 'https://aomiialtegtzbjtbcjem.supabase.co',
    publishableKey: 'sb_publishable_uyxP115aKWXRYcpmHcVPlw_BZPjyKGl',
  );
  runApp(const EnigmaApp());
}

const bg = Color(0xFF070B18);
const panel = Color(0xFF111A30);
const cyan = Color(0xFF54E7F2);
const violet = Color(0xFF9B7CFF);

class EnigmaApp extends StatelessWidget {
  const EnigmaApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ENIGMA RU',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: bg,
        colorScheme: const ColorScheme.dark(
          primary: cyan,
          secondary: violet,
          surface: panel,
        ),
        useMaterial3: true,
      ),
      home: const CipherHome(),
    );
  }
}

class CipherHome extends StatefulWidget {
  const CipherHome({super.key});

  @override
  State<CipherHome> createState() => _CipherHomeState();
}

class _CipherHomeState extends State<CipherHome> {
  final input = TextEditingController();
  final password = TextEditingController();
  String result = '';
  bool busy = false;
  bool obscure = true;

  Future<SecretKey> _deriveKey(String passphrase, List<int> salt) {
    final kdf = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations:  namedIterations,
      bits: 256,
    );
    return kdf.deriveKey(
      secretKey: SecretKey(utf8.encode(passphrase)),
      nonce: salt,
    );
  }

  static const int namedIterations = 210000;

  List<int> _randomBytes(int count) {
    final random = Random.secure();
    return List<int>.generate(count, (_) => random.nextInt(256));
  }

  Future<void> encryptMessage() async {
    if (input.text.trim().isEmpty || password.text.isEmpty) {
      _show('Введите сообщение и секретную фразу.');
      return;
    }
    setState(() => busy = true);
    try {
      final salt = _randomBytes(16);
      final nonce = _randomBytes(12);
      final key = await _deriveKey(password.text, salt);
      final box = await AesGcm.with256bits().encrypt(
        utf8.encode(input.text),
        secretKey: key,
        nonce: nonce,
      );
      final payload = jsonEncode({
        'v': 1,
        'alg': 'AES-256-GCM',
        'salt': base64Encode(salt),
        'nonce': base64Encode(nonce),
        'mac': base64Encode(box.mac.bytes),
        'data': base64Encode(box.cipherText),
      });
      setState(() => result = 'ENIGMA1:$payload');
    } catch (_) {
      _show('Не удалось зашифровать сообщение.');
    } finally {
      setState(() => busy = false);
    }
  }

  Future<void> decryptMessage() async {
    if (input.text.trim().isEmpty || password.text.isEmpty) {
      _show('Вставьте шифротекст и введите секретную фразу.');
      return;
    }
    setState(() => busy = true);
    try {
      final raw = input.text.trim();
      if (!raw.startsWith('ENIGMA1:')) {
        throw const FormatException('Unknown format');
      }
      final data = jsonDecode(raw.substring(8)) as Map<String, dynamic>;
      final salt = base64Decode(data['salt'] as String);
      final nonce = base64Decode(data['nonce'] as String);
      final mac = Mac(base64Decode(data['mac'] as String));
      final cipherText = base64Decode(data['data'] as String);
      final key = await _deriveKey(password.text, salt);
      final clear = await AesGcm.with256bits().decrypt(
        SecretBox(cipherText, nonce: nonce, mac: mac),
        secretKey: key,
      );
      setState(() => result = utf8.decode(clear));
    } on SecretBoxAuthenticationError {
      setState(() => result = '');
      _show('Неверная секретная фраза или сообщение повреждено.');
    } catch (_) {
      setState(() => result = '');
      _show('Не удалось расшифровать. Проверьте формат и секретную фразу.');
    } finally {
      setState(() => busy = false);
    }
  }

  void _show(String text) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  @override
  void dispose() {
    input.dispose();
    password.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Stack(
        children: [
          const Positioned(top: -100, right: -80, child: _Glow(size: 260, color: violet)),
          const Positioned(bottom: 80, left: -120, child: _Glow(size: 260, color: cyan)),
          SafeArea(
            child: ListView(
              padding: const EdgeInsets.fromLTRB(20, 18, 20, 30),
              children: [
                Row(
                  children: [
                    Container(
                      width: 46, height: 46,
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(15),
                        border: Border.all(color: cyan.withOpacity(.65)),
                        color: cyan.withOpacity(.08),
                      ),
                      child: const Icon(Icons.hub_rounded, color: cyan),
                    ),
                    const SizedBox(width: 12),
                    const Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('ENIGMA RU', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w900, letterSpacing: 2)),
                        Text('ЗАЩИЩЁННАЯ СВЯЗЬ', style: TextStyle(fontSize: 10, color: cyan, letterSpacing: 2)),
                      ],
                    ),
                    const Spacer(),
                    const Icon(Icons.shield_outlined, color: cyan),
                  ],
                ),
                const SizedBox(height: 34),
                const Text('ТВОЁ СООБЩЕНИЕ', style: TextStyle(color: cyan, fontSize: 11, letterSpacing: 2, fontWeight: FontWeight.bold)),
                const SizedBox(height: 10),
                _glass(
                  child: TextField(
                    controller: input,
                    minLines: 5,
                    maxLines: 8,
                    decoration: const InputDecoration(
                      hintText: 'Напиши сообщение или вставь шифротекст…',
                      border: InputBorder.none,
                    ),
                  ),
                ),
                const SizedBox(height: 20),
                const Text('СЕКРЕТНАЯ ФРАЗА', style: TextStyle(color: cyan, fontSize: 11, letterSpacing: 2, fontWeight: FontWeight.bold)),
                const SizedBox(height: 10),
                _glass(
                  child: TextField(
                    controller: password,
                    obscureText: obscure,
                    decoration: InputDecoration(
                      hintText: 'Придумай общую секретную фразу',
                      border: InputBorder.none,
                      suffixIcon: IconButton(
                        onPressed: () => setState(() => obscure = !obscure),
                        icon: Icon(obscure ? Icons.visibility : Icons.visibility_off, color: violet),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                Row(
                  children: [
                    Expanded(child: _action('ЗАШИФРОВАТЬ', Icons.lock, encryptMessage)),
                    const SizedBox(width: 10),
                    Expanded(child: _action('РАСШИФРОВАТЬ', Icons.lock_open, decryptMessage, secondary: true)),
                  ],
                ),
                const SizedBox(height: 26),
                Row(
                  children: const [
                    Text('РЕЗУЛЬТАТ', style: TextStyle(color: cyan, fontSize: 11, letterSpacing: 2, fontWeight: FontWeight.bold)),
                    Spacer(),
                    Text('AES-256-GCM', style: TextStyle(color: violet, fontSize: 10, letterSpacing: 1)),
                  ],
                ),
                const SizedBox(height: 10),
                _glass(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      SelectableText(
                        result.isEmpty ? 'Здесь появится результат операции…' : result,
                        style: TextStyle(color: result.isEmpty ? Colors.white38 : Colors.white, height: 1.5),
                      ),
                      if (result.isNotEmpty) ...[
                        const SizedBox(height: 12),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(
                            onPressed: () {
                              Clipboard.setData(ClipboardData(text: result));
                              _show('Результат скопирован.');
                            },
                            icon: const Icon(Icons.copy, size: 16),
                            label: const Text('КОПИРОВАТЬ'),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 22),
                const Text(
                  'ПЕРВАЯ ВЕРСИЯ • ЛОКАЛЬНОЕ ШИФРОВАНИЕ\nОбмен сообщениями между пользователями и безопасная доставка будут следующим этапом.',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: Colors.white38, fontSize: 10, height: 1.6, letterSpacing: .5),
                ),
              ],
            ),
          ),
          if (busy)
            Container(
              color: bg.withOpacity(.72),
              child: const Center(child: CircularProgressIndicator(color: cyan)),
            ),
        ],
      ),
    );
  }

  Widget _glass({required Widget child}) => Container(
    padding: const EdgeInsets.all(15),
    decoration: BoxDecoration(
      color: panel.withOpacity(.88),
      borderRadius: BorderRadius.circular(18),
      border: Border.all(color: cyan.withOpacity(.18)),
      boxShadow: [BoxShadow(color: cyan.withOpacity(.04), blurRadius: 24)],
    ),
    child: child,
  );

  Widget _action(String label, IconData icon, VoidCallback onTap, {bool secondary = false}) {
    return SizedBox(
      height: 54,
      child: FilledButton.icon(
        onPressed: busy ? null : onTap,
        icon: Icon(icon, size: 18),
        label: Text(label, style: const TextStyle(fontSize: 10, fontWeight: FontWeight.bold)),
        style: FilledButton.styleFrom(
          backgroundColor: secondary ? violet.withOpacity(.18) : cyan.withOpacity(.16),
          foregroundColor: secondary ? const Color(0xFFC9B9FF) : cyan,
          side: BorderSide(color: secondary ? violet.withOpacity(.55) : cyan.withOpacity(.55)),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        ),
      ),
    );
  }
}

class _Glow extends StatelessWidget {
  final double size;
  final Color color;
  const _Glow({required this.size, required this.color});

  @override
  Widget build(BuildContext context) => IgnorePointer(
    child: Container(
      width: size, height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        gradient: RadialGradient(colors: [color.withOpacity(.16), color.withOpacity(0)]),
      ),
    ),
  );
}
