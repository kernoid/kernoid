// SPDX-License-Identifier: MIT
//! The schemas of KPR 0016, 4 – shared by the tests.

#![allow(dead_code)]

pub const CODE_HOSTING: &str = r#"
type user {}

type org {
  relation owner: user granted by owner
  relation member: user | team#member granted by admin
  permission admin = owner
  permission read = member | admin
}

type team {
  relation org: org granted by org->admin
  relation maintainer: user granted by org->admin
  relation member: user | team#member granted by maintainer | org->admin
}

type repo {
  relation org: org
  relation everyone: user:* granted by admin              // public repositories
  relation reader: user | team#member granted by admin
  relation writer: user | team#member granted by admin
  relation maintainer: user | team#member granted by admin
  permission admin = maintainer | org->admin
  permission write = writer | admin
  permission read = reader | write | everyone | org->read

  assert public_is_read_only: never user:* write
}

type branch {
  relation repo: repo
  relation frozen: user:* granted by repo->admin          // a frozen branch takes no pushes
  permission push = repo->write - frozen
}
"#;

pub const ARCHIVE: &str = r#"
type person {}

type group {
  relation manager: person granted by manager
  relation member: person | group#member granted by manager
}

type space {
  relation admin: person granted by admin
  relation member: person | group#member granted by admin
}

type link {}                                               // a guest link (section 10)

type folder {
  relation space: space
  relation parent: folder
  relation editor: person | group#member granted by manage
  relation viewer: person | group#member | link granted by manage valid at most 30d
  permission manage = space->admin | parent->manage
  permission edit = editor | manage | parent->edit
  permission view = viewer | edit | parent->view
}

type document {
  relation folder: folder
  relation owner: person granted by folder->edit
  relation private: person:* granted by owner               // only the owner sees it
  permission edit = owner | (folder->edit - private)
  permission view = owner | (folder->view - private)

  assert links_only_read: never link edit
}
"#;

pub const SHEET_MUSIC: &str = r#"
type member {}
type link {}

type org {
  relation admin: member granted by admin
  relation librarian: member granted by admin
  relation member: member granted by admin
  permission library = librarian | admin
}

type ensemble {
  relation org: org
  relation leader: member granted by org->admin
  relation player: member granted by leader | org->admin
  permission manage = leader | org->admin
  permission library = org->library
}

type part {
  relation ensemble: ensemble
  relation holder: member | link granted by ensemble->manage | ensemble->library valid at most 30d
  permission read = holder | ensemble->manage
}
"#;

pub const BOOKKEEPING: &str = r#"
type user {}

type company {
  relation owner: user granted by owner
  relation clerk: user granted by owner
  relation advisor: user granted by owner                  // the tax adviser
  permission book = owner | clerk
  permission read = book | advisor

  assert advisor_reads: advisor apart book
}

type ledger {
  relation company: company
  permission book = company->book
  permission read = company->read
}

type voucher {
  relation ledger: ledger
  permission book = ledger->book
  permission read = ledger->read
}
"#;
