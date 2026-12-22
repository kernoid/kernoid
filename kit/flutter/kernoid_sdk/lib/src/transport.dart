// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:http/http.dart' as http;

/// Whether a URL may carry a login: HTTPS, or this machine.
bool isSafe(Uri url) {
  final host = url.host;
  return url.isScheme('https') ||
      (url.isScheme('http') &&
          (host == 'localhost' || host.endsWith('.localhost') || host == '127.0.0.1' || host == '::1'));
}

/// A request whose body can be sent as a stream, and that can be cut off.
class CuttableRequest extends http.BaseRequest with http.Abortable {
  final Stream<List<int>>? _body;

  @override
  final Future<void>? abortTrigger;

  /// Its body is [body], of [length] bytes; it is cut off when [abortTrigger] completes.
  CuttableRequest(super.method, super.url, {this._body, int? length, this.abortTrigger}) {
    contentLength = length ?? 0;
  }

  @override
  http.ByteStream finalize() {
    super.finalize();
    return http.ByteStream(_body ?? const Stream.empty());
  }
}
