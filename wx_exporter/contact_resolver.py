"""多版本微信联系人/群名称解析器（支持 4.x / 3.x / iOS protobuf BLOB 及消息兜底挖掘）。"""

from __future__ import annotations

import hashlib
import html
import re
import sqlite3
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from .models import ChatTarget

_GROUP_RENAME_RE = re.compile(r'修改群名为[“"「]([^”"」]{1,80})[”"」]')
_GROUP_RENAME_EN_RE = re.compile(r'changed the group name to ["“]([^"”]{1,80})["”]')
_REFER_USER_RE = re.compile(r"<chatusr>(.*?)</chatusr>", re.DOTALL)
_REFER_NAME_RE = re.compile(r"<displayname>(.*?)</displayname>", re.DOTALL)


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            break
    return result, pos


def parse_wcdb_remark_blob(blob: object) -> Tuple[str, str, str]:
    """
    解析 iOS / macOS 微信 WCDB_Contact.sqlite 中 Friend.dbContactRemark 的 protobuf 二进制字段。

    常见字段编号：
      field 1: nickname（昵称 / 群名称）
      field 2: alias（微信号）
      field 3: remark（备注名）
    Returns:
      (nickname, remark, alias)
    """
    if not blob:
        return "", "", ""
    if isinstance(blob, memoryview):
        data = blob.tobytes()
    elif isinstance(blob, (bytes, bytearray)):
        data = bytes(blob)
    else:
        return "", "", ""

    fields: Dict[int, str] = {}
    pos = 0
    n = len(data)
    while pos < n:
        tag, pos = _read_varint(data, pos)
        if tag == 0:
            break
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # varint
            _, pos = _read_varint(data, pos)
        elif wire_type == 1:  # 64-bit
            pos += 8
        elif wire_type == 2:  # length-delimited
            length, pos = _read_varint(data, pos)
            if length < 0 or pos + length > n:
                break
            chunk = data[pos : pos + length]
            pos += length
            if field_num in (1, 2, 3) and field_num not in fields:
                try:
                    text = chunk.decode("utf-8").strip()
                    if text:
                        fields[field_num] = text
                except UnicodeDecodeError:
                    pass
        elif wire_type == 5:  # 32-bit
            pos += 4
        else:
            break

    return fields.get(1, ""), fields.get(3, ""), fields.get(2, "")


def _merge_contact(
    cmap: Dict[str, ChatTarget],
    cid: str,
    nickname: str = "",
    remark: str = "",
    name: str = "",
    chat_type: str = "",
) -> None:
    cid = (cid or "").strip()
    if not cid:
        return
    ctype = chat_type or ("group" if "@chatroom" in cid else "person")
    nick = (nickname or "").strip()
    rem = (remark or "").strip()
    display = (rem or name or nick or "").strip()

    if cid not in cmap:
        cmap[cid] = ChatTarget(
            chat_id=cid,
            name=display or cid,
            chat_type=ctype,
            remark=rem,
            nickname=nick,
        )
        return

    cur = cmap[cid]
    if rem and not cur.remark:
        cur.remark = rem
    if nick and not cur.nickname:
        cur.nickname = nick
    if display and (not cur.name or cur.name == cur.chat_id):
        cur.name = display


def load_all_contacts_from_dbs(
    db_files: List[Path],
) -> Tuple[Dict[str, ChatTarget], Dict[str, str], bool]:
    """
    扫描所有可读 SQLite 文件，尽量提取所有联系人昵称、备注与群名称。

    Returns:
      (contact_map, md5_to_chat_id, found_contact_table)
    """
    cmap: Dict[str, ChatTarget] = {}
    md5_to_cid: Dict[str, str] = {}
    found_contact_table = False

    for db in db_files:
        try:
            with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }

                # 1. 本工具标准/演示库 contacts 表
                if "contacts" in tables:
                    found_contact_table = True
                    for cid, name, ctype, remark, nick in conn.execute(
                        "SELECT chat_id, name, chat_type, remark, nickname FROM contacts"
                    ):
                        _merge_contact(
                            cmap,
                            str(cid or ""),
                            nickname=str(nick or ""),
                            remark=str(remark or ""),
                            name=str(name or ""),
                            chat_type=str(ctype or ""),
                        )

                # 2. 微信 4.x contact / rcontact 表
                for tbl in ("contact", "rcontact"):
                    if tbl not in tables:
                        continue
                    cols = {
                        r[1].lower(): r[1]
                        for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()
                    }
                    u_col = cols.get("username") or cols.get("user_name")
                    if not u_col:
                        continue
                    found_contact_table = True
                    n_col = cols.get("nick_name") or cols.get("nickname")
                    r_col = cols.get("remark")
                    sel_n = f'"{n_col}"' if n_col else "''"
                    sel_r = f'"{r_col}"' if r_col else "''"
                    for uname, nick, remark in conn.execute(
                        f'SELECT "{u_col}", {sel_n}, {sel_r} FROM "{tbl}"'
                    ):
                        cid = str(uname or "").strip()
                        if cid:
                            md5_to_cid[hashlib.md5(cid.encode("utf-8")).hexdigest()] = cid
                            _merge_contact(
                                cmap,
                                cid,
                                nickname=str(nick or ""),
                                remark=str(remark or ""),
                            )

                # 3. 微信 3.x Windows MicroMsg.db -> Contact 表
                if "Contact" in tables:
                    cols = {
                        r[1].lower(): r[1]
                        for r in conn.execute('PRAGMA table_info("Contact")').fetchall()
                    }
                    u_col = cols.get("username")
                    if u_col:
                        found_contact_table = True
                        n_col = cols.get("nickname")
                        r_col = cols.get("remark")
                        sel_n = f'"{n_col}"' if n_col else "''"
                        sel_r = f'"{r_col}"' if r_col else "''"
                        for uname, nick, remark in conn.execute(
                            f'SELECT "{u_col}", {sel_n}, {sel_r} FROM "Contact"'
                        ):
                            cid = str(uname or "").strip()
                            if cid:
                                md5_to_cid[hashlib.md5(cid.encode("utf-8")).hexdigest()] = cid
                                _merge_contact(
                                    cmap,
                                    cid,
                                    nickname=str(nick or ""),
                                    remark=str(remark or ""),
                                )

                # 4. iOS WCDB_Contact.sqlite (Friend) & macOS 3.x (WCContact)
                for tbl in ("Friend", "WCContact", "WCContact_new"):
                    if tbl not in tables:
                        continue
                    cols = {
                        r[1].lower(): r[1]
                        for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()
                    }
                    u_col = cols.get("username") or cols.get("m_nsusrname")
                    if not u_col:
                        continue
                    found_contact_table = True
                    blob_col = cols.get("dbcontactremark")
                    n_col = cols.get("nickname") or cols.get("m_nsnickname")
                    r_col = cols.get("remark") or cols.get("m_nsremark")

                    sel_blob = f'"{blob_col}"' if blob_col else "NULL"
                    sel_n = f'"{n_col}"' if n_col else "''"
                    sel_r = f'"{r_col}"' if r_col else "''"

                    for uname, blob_val, nick, remark in conn.execute(
                        f'SELECT "{u_col}", {sel_blob}, {sel_n}, {sel_r} FROM "{tbl}"'
                    ):
                        cid = str(uname or "").strip()
                        if not cid:
                            continue
                        md5_to_cid[hashlib.md5(cid.encode("utf-8")).hexdigest()] = cid
                        b_nick, b_remark, _alias = parse_wcdb_remark_blob(blob_val)
                        final_nick = str(nick or "").strip() or b_nick
                        final_remark = str(remark or "").strip() or b_remark
                        _merge_contact(
                            cmap,
                            cid,
                            nickname=final_nick,
                            remark=final_remark,
                        )
        except sqlite3.Error:
            continue

    return cmap, md5_to_cid, found_contact_table


def mine_names_from_raw_messages(
    chat_id: str,
    raw_contents: Iterable[str],
    cmap: Dict[str, ChatTarget],
) -> None:
    """
    兜底名称挖掘：当缺少 contact.db 或某些群/成员未收录时，
    从系统消息（修改群名）和引用回复 XML（<chatusr>/<displayname>）中自动还原真实名称。
    """
    need_group_name = "@chatroom" in chat_id and (
        chat_id not in cmap or cmap[chat_id].display_name == chat_id
    )
    latest_group_name = ""

    for raw in raw_contents:
        if not raw:
            continue
        if need_group_name and ("修改群名为" in raw or "group name to" in raw):
            m = _GROUP_RENAME_RE.search(raw) or _GROUP_RENAME_EN_RE.search(raw)
            if m:
                latest_group_name = html.unescape(m.group(1)).strip()

        if "<refermsg>" in raw:
            u_m = _REFER_USER_RE.search(raw)
            n_m = _REFER_NAME_RE.search(raw)
            if u_m and n_m:
                uid = html.unescape(u_m.group(1)).strip()
                uname = html.unescape(n_m.group(1)).strip()
                if uid and uname and uid != uname:
                    _merge_contact(cmap, uid, nickname=uname)

    if need_group_name and latest_group_name:
        _merge_contact(cmap, chat_id, name=latest_group_name, chat_type="group")
