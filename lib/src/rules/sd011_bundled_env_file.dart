import 'package:yaml/yaml.dart';

import '../rule.dart';
import '../scan_file.dart';

/// SD011 — an env file listed as a Flutter asset.
///
/// Flutter copies assets into the APK, AAB and IPA as they are, so
/// anyone who unzips the app reads the file. The finding does not depend
/// on what the file holds in the repository: CI often appends real
/// credentials to it right before the build.
///
/// A folder entry (`assets/`) ships every file directly inside it,
/// dotfiles included, so the folder is listed too.
class BundledEnvFileRule extends TextRule {
  const BundledEnvFileRule();

  @override
  String get id => 'SD011';

  @override
  String get title => 'Env file bundled as a Flutter asset';

  @override
  Severity get severity => Severity.high;

  @override
  String get description =>
      'Assets ship inside the app as readable files, so every value in a '
      'bundled env file can be extracted. Keep secrets on a server and '
      'pass build configuration with --dart-define-from-file.';

  @override
  String get masvs => 'MASVS-STORAGE-1';

  @override
  int get cwe => 538;

  @override
  bool appliesTo(ScanFile file) =>
      file.kind == FileKind.pubspec &&
      file.path.split('/').last == 'pubspec.yaml';

  @override
  List<Finding> check(ScanFile file) {
    final findings = <Finding>[];
    for (final (asset, node) in _assets(file.content)) {
      final String message;
      if (asset.endsWith('/')) {
        final envFiles = file.filesIn(asset).where(_isEnvFile).toList()..sort();
        if (envFiles.isEmpty) continue;
        message = "Asset folder '$asset' bundles ${envFiles.join(', ')} "
            'into the app as a readable file. Move it out of the folder.';
      } else {
        if (!_isEnvFile(asset.split('/').last)) continue;
        message = "'$asset' is bundled into the app as a readable file. "
            'Remove it from the assets.';
      }
      final position = file.positionOf(node.span.start.offset);
      findings.add(
        Finding(
          rule: this,
          path: file.path,
          line: position.line,
          column: position.column,
          message: message,
        ),
      );
    }
    return findings;
  }

  /// Entries of `flutter: assets:`, each either a plain path or a map
  /// with a `path` key (flavored or transformed assets). A pubspec that
  /// does not parse has nothing reliable to report.
  static Iterable<(String, YamlNode)> _assets(String content) sync* {
    final YamlNode root;
    try {
      root = loadYamlNode(content);
    } on YamlException {
      return;
    }
    final flutter = root is YamlMap ? root['flutter'] : null;
    final assets = flutter is YamlMap ? flutter['assets'] : null;
    if (assets is! YamlList) return;
    for (final entry in assets.nodes) {
      final node = entry is YamlMap ? entry.nodes['path'] : entry;
      final value = node?.value;
      if (node != null && value is String) yield (value, node);
    }
  }

  /// Suffixes of committed templates, which hold no real values.
  static final _template =
      RegExp(r'\.(example|sample|template|dist)$', caseSensitive: false);

  /// `.env`, `.env.prod`, `prod.env`, and the dotless `env` / `dotenv`
  /// names used because web servers often refuse to serve dotfiles.
  static final _envName =
      RegExp(r'^(\.env(\..+)?|.+\.env|env|dotenv)$', caseSensitive: false);

  static bool _isEnvFile(String name) =>
      _envName.hasMatch(name) && !_template.hasMatch(name);
}
