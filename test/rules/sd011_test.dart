import 'dart:io';

import 'package:security_doctor/security_doctor.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

void main() {
  const rule = BundledEnvFileRule();

  List<Finding> checkPubspec(String content) => rule.check(
        ScanFile(
          path: 'pubspec.yaml',
          content: content,
          kind: FileKind.pubspec,
        ),
      );

  test('metadata', () {
    expect(rule.id, 'SD011');
    expect(rule.severity, Severity.high);
    expect(rule.masvs, 'MASVS-STORAGE-1');
    expect(rule.cwe, 538);
  });

  test('flags env files listed as assets, at the line of the entry', () {
    final findings = checkTextFixture(
      rule,
      'sd011/vulnerable_pubspec.yaml',
      kind: FileKind.pubspec,
      path: 'pubspec.yaml',
    );
    expect(findings.map((f) => f.line), [7, 8, 9, 12]);
    expect(findings.first.column, 7);
    expect(findings.first.message, contains("'.env'"));
    expect(findings[2].message, contains("'.env.staging'"));
  });

  test('stays quiet on templates, comments and lookalike names', () {
    expect(
      checkTextFixture(
        rule,
        'sd011/clean_pubspec.yaml',
        kind: FileKind.pubspec,
        path: 'pubspec.yaml',
      ),
      isEmpty,
    );
  });

  test('stays quiet without assets or on a malformed pubspec', () {
    expect(checkPubspec(''), isEmpty);
    expect(checkPubspec('name: app'), isEmpty);
    expect(checkPubspec('flutter:'), isEmpty);
    expect(checkPubspec('flutter:\n  assets:'), isEmpty);
    expect(checkPubspec('flutter:\n  assets: .env'), isEmpty);
    expect(checkPubspec('flutter:\n  assets:\n    - 1\n    - a: b'), isEmpty);
    expect(checkPubspec('flutter: [unclosed'), isEmpty);
  });

  test('does not read pubspec.lock', () {
    final lock = ScanFile(
      path: 'pubspec.lock',
      content: '',
      kind: FileKind.pubspec,
    );
    expect(rule.appliesTo(lock), isFalse);
  });

  group('asset folders', () {
    late Directory root;

    setUp(() => root = Directory.systemTemp.createTempSync('sd011_'));
    tearDown(() => root.deleteSync(recursive: true));

    void write(String path, [String content = '']) => File('${root.path}/$path')
      ..createSync(recursive: true)
      ..writeAsStringSync(content);

    List<Finding> audit() =>
        SecurityAuditor(rules: const [rule]).audit(root).findings;

    const pubspec = 'flutter:\n  assets:\n    - assets/\n';

    test('flags a folder that holds an env file', () {
      write('pubspec.yaml', pubspec);
      write('assets/logo.png');
      write('assets/.env');
      final finding = audit().single;
      expect(finding.line, 3);
      expect(finding.message, contains("'assets/' bundles .env "));
    });

    test('resolves the folder from the pubspec of a nested package', () {
      write('pubspec.yaml', 'name: root');
      write('packages/app/pubspec.yaml', pubspec);
      write('packages/app/assets/.env');
      expect(audit().single.path, 'packages/app/pubspec.yaml');
    });

    test('stays quiet on env files Flutter would not bundle', () {
      write('pubspec.yaml', pubspec);
      write('.env');
      write('assets/.env.example');
      write('assets/nested/.env');
      expect(audit(), isEmpty);
    });

    test('stays quiet when the folder does not exist', () {
      write('pubspec.yaml', pubspec);
      expect(audit(), isEmpty);
    });
  });
}
