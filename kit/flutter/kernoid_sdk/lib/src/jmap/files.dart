// SPDX-License-Identifier: MIT
// Files: draft-ietf-jmap-filenode as KPR 0005, 8 takes it.
import 'types.dart';

/// What the person may do with a file or directory.
extension type FileRights(Json json) implements Json {
  /// See it.
  bool get mayRead => json['mayRead'] == true;

  /// Put something into it.
  bool get mayAddChildren => json['mayAddChildren'] == true;

  /// Rename it.
  bool get mayRename => json['mayRename'] == true;

  /// Destroy it.
  bool get mayDelete => json['mayDelete'] == true;

  /// Change what is in the file.
  bool get mayModifyContent => json['mayModifyContent'] == true;

  /// Share it.
  bool get mayShare => json['mayShare'] == true;
}

/// A file or a directory.
extension type FileNode(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<FileNode>('FileNode', filesCapability, queried: true);

  /// A new file, its content uploaded before (`JmapClient.upload`); [parentId] null is the top.
  FileNode.file({required String name, required Id blobId, Id? parentId, String? mediaType, Json more = const {}})
    : this({'@type': 'File', 'name': name, 'parentId': parentId, 'blobId': blobId, 'mediaType': ?mediaType, ...more});

  /// A new directory; [parentId] null is the top.
  FileNode.directory({required String name, Id? parentId, Json more = const {}})
    : this({'@type': 'Directory', 'name': name, 'parentId': parentId, ...more});

  /// Whether it is a directory.
  bool get isDirectory => json['@type'] == 'Directory';

  /// The directory it is in; null at the top.
  Id? get parentId => json['parentId'] as Id?;

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// Of a directory: `trash`, `home` …
  String? get role => json['role'] as String?;

  /// Of a file: its content, for `JmapClient.download`.
  Id? get blobId => json['blobId'] as Id?;

  /// Of a file: its bytes.
  int? get size => (json['size'] as num?)?.toInt();

  /// Of a file: `text/plain`.
  String? get mediaType => json['mediaType'] as String?;

  /// When its content was last changed.
  DateTime? get modified => DateTime.tryParse(json['modified'] as String? ?? '');

  /// What the person may do with it.
  FileRights get myRights => FileRights(json['myRights'] as Json? ?? const {});
}

/// Which files and directories a `FileNode/query` finds.
extension type FileNodeFilter._(Filter json) implements Filter {
  /// Nodes that meet all of these. [nameMatch] knows `*`, `?` and brackets; [text] looks into the content, too.
  FileNodeFilter({
    bool? isTopLevel,
    Id? parentId,
    Id? ancestorId,
    String? role,
    String? name,
    String? nameMatch,
    String? text,
    Json more = const {},
  }) : this._(
         Filter(
           given({
             'isTopLevel': isTopLevel,
             'parentId': parentId,
             'ancestorId': ancestorId,
             'role': role,
             'name': name,
             'nameMatch': nameMatch,
             'text': text,
           }, more),
         ),
       );
}
