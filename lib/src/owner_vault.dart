part of 'vault.dart';

/// Trusted local snapshots only. Keep the confirmed head in protected storage.
/// Only ciphertext, IDs and proofs may cross the relay.
class OwnerVault {
  final Json _head, _sealed;
  OwnerVault._(this._head, this._sealed);
  Json get head => _snapshot(_head);
  Json get sealed => _snapshot(_sealed);
  List<String> get ids =>
      [for (final row in _sealed['catalog']['entries']) row['id'] as String];

  static void checkCatalog(Json p, Json c) {
    _fields(c, 'action item entries');
    _name3(c['item']);
    final factors = p['factors'] as List;
    _check3(p['revision'] == p['credentialVersion'] &&
        p['maxSeconds'] == 60 &&
        factors.any((f) => f['kind'] == 'phone') &&
        factors.any((f) => f['kind'] == 'fido'));
    final rows = c['entries'] as List;
    if (p['revision'] == 1) {
      _check3(c['action'] == 'setup' && c['item'] == 'all' && rows.isEmpty);
    } else {
      _check3(['create', 'update', 'remove', 'rekey'].contains(c['action']));
    }
    var last = '';
    for (final row in rows) {
      _fields(row, 'id revision previous sealHash');
      _name3(row['id']);
      _name3('id.${row['id']}');
      _binary3(row['sealHash'], 32);
      _binary3(row['previous'], 32);
      _check3(last.compareTo(row['id']) < 0 &&
          _positive(row['revision'], p['revision']) > 1);
      last = row['id'];
    }
  }

  static Future<OwnerVault> load(Json trustedHead, Json data) async {
    final h = _snapshot(trustedHead), s = _snapshot(data);
    _check3(s.containsKey('catalog') &&
        canonicalJson(h) ==
            canonicalJson(await OwnerPhone.pin(h['policy'], s)));
    return OwnerVault._(h, s);
  }

  static Future<OwnerVault> _make(Json policy, Json catalog) async {
    final s = await OwnerPhone.sealLocal(policy, _random(32));
    s['catalog'] = catalog;
    return OwnerVault._(await OwnerPhone.pin(policy, s), s);
  }

  static Future<OwnerVault> setup(Json scope, List factors) => _make(
      _snapshot({
        'v': 3,
        'scope': scope,
        'factors': factors,
        'revision': 1,
        'credentialVersion': 1,
        'previous': 'genesis',
        'maxSeconds': 60,
        'operations': ['vault.manage']
      }),
      {'action': 'setup', 'item': 'all', 'entries': []});

  Json _itemPolicy(Json p, Json row) => {
        ...p,
        'revision': row['revision'],
        'credentialVersion': row['revision'],
        'previous': row['previous'],
        'operations': ['vault.entry', 'id.${row['id']}']
      };

  Future<Uint8List> open(OwnerPhone phone, String id, Json box,
      Future<String> Function(String nonce) freshness) async {
    final row = (_sealed['catalog']['entries'] as List)
        .singleWhere((r) => r['id'] == id);
    return phone.open({
      'policy': _itemPolicy(_head['policy'], row),
      'sealHash': row['sealHash']
    }, box, freshness);
  }

  /// Each draft stays on the initiating device through approval. The target
  /// commits it only after checking the approval, session and new pair proofs.
  Future<OwnerVaultDraft> edit(String action, String id,
      {Uint8List? value}) async {
    _name3(id);
    _check3(['create', 'remove', 'update'].contains(action) &&
        (action == 'create') != ids.contains(id) &&
        (action == 'remove') == (value == null));
    return _prepare(action, id, null, value, null);
  }

  Future<OwnerVaultDraft> rekey(
          List factors, Future<Uint8List> Function(String id) openEntry) =>
      _prepare('rekey', 'all', _snapshot({'factors': factors})['factors'], null,
          openEntry);

  Future<OwnerVaultDraft> _prepare(
      String action,
      String id,
      List? factors,
      Uint8List? value,
      Future<Uint8List> Function(String id)? openEntry) async {
    final old = head['policy'],
        rev = old['revision'] + 1,
        previous = await _digest(_head);
    final p = <String, dynamic>{
      ...old,
      'revision': rev,
      'credentialVersion': rev,
      'previous': previous,
      'factors': factors ?? old['factors']
    };
    _policy3(p);
    final rows = <Json>[], items = <Json>[];
    Future<void> add(String key, Uint8List bytes) async {
      final row = <String, dynamic>{
        'id': key,
        'revision': rev,
        'previous': previous
      };
      final box = await OwnerPhone.sealLocal(_itemPolicy(p, row), bytes);
      row['sealHash'] = await _digest(box);
      rows.add(row);
      items.add(box);
    }

    for (final row in sealed['catalog']['entries']) {
      if (openEntry != null) {
        final bytes = await openEntry(row['id']);
        try {
          await add(row['id'], bytes);
        } finally {
          _wipe(bytes);
        }
      } else if (row['id'] != id) {
        rows.add(row);
      }
    }
    if (value != null) await add(id, value);
    rows.sort((a, b) => (a['id'] as String).compareTo(b['id']));
    final next =
        await _make(p, {'action': action, 'item': id, 'entries': rows});
    await OwnerPhone._successor(_head, next._head);
    return OwnerVaultDraft._(this, next, items);
  }
}

class OwnerVaultDraft {
  final OwnerVault _current, next;
  final List<Json> _items;
  OwnerVaultDraft._(this._current, this.next, this._items);
  Json get upload => {
        'head': next.head,
        'sealed': next.sealed,
        'items': _items.map(_snapshot).toList()
      };
  Future<Json> approve(OwnerPhone phone, Json ticket) async {
    final c = next._sealed['catalog'];
    final t = _snapshot(ticket);
    await OwnerPhone.review(_current.head, t, preparedNext: next.head);
    _check3(await phone.confirm(canonicalJson(
        [c['action'], c['item'], next._head['policy']['scope']])));
    return phone.approve(_current.head, t, preparedNext: next.head);
  }

  Future<OwnerVault> committed(Json change) async {
    _check3(canonicalJson(await OwnerPhone.advance(_current.head, change)) ==
        canonicalJson(next.head));
    return next;
  }
}
