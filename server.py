import os, re, socket, datetime, pathlib

HOST = "127.0.0.1"
PORT = 8000            # Django runserver가 켜져 있으면 충돌, 필요시 8080 등으로 변경
BACKLOG = 5
READ_CHUNK = 65536

REQUEST_DIR = pathlib.Path("request"); REQUEST_DIR.mkdir(exist_ok=True)
IMAGE_DIR   = pathlib.Path("images");  IMAGE_DIR.mkdir(exist_ok=True)

CRLF2 = b"\r\n\r\n"

def nowstamp():
    return datetime.datetime.now().strftime("%Y-%m-%d-%H-%M-%S")

def parse_headers(raw_head: bytes):
    # HTTP/1.x 헤더는 latin-1 권장(바이너리 보존)
    text = raw_head.decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    req_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return req_line, headers

def sniff_image_ext(content: bytes, content_type: str | None):
    if content_type:
        ct = content_type.lower()
        if "jpeg" in ct or "jpg" in ct: return ".jpg"
        if "png" in ct: return ".png"
        if "gif" in ct: return ".gif"
        if "webp" in ct: return ".webp"
    if content.startswith(b"\xff\xd8\xff"): return ".jpg"
    if content.startswith(b"\x89PNG\r\n\x1a\n"): return ".png"
    if content.startswith(b"GIF87a") or content.startswith(b"GIF89a"): return ".gif"
    if content.startswith(b"RIFF") and b"WEBP" in content[:16]: return ".webp"
    return ".bin"

def save_raw_request(raw: bytes):
    path = REQUEST_DIR / f"{nowstamp()}.bin"
    with open(path, "wb") as f:
        f.write(raw)
    return str(path)

def extract_multipart_image(body: bytes, boundary: bytes):
    """
    multipart/form-data 파싱:
    - boundary 기준으로 분해
    - name="image" 파트를 찾아 파일로 저장
    """
    delim = b"--" + boundary
    parts = body.split(delim)
    saved_path = None

    for part in parts:
        part = part.lstrip(b"\r\n")
        if not part or part.startswith(b"--"):   # 종료 구분자 등
            continue

        idx = part.find(CRLF2)
        if idx < 0:
            continue

        head = part[:idx]
        content = part[idx+4:]
        # part 끝의 CRLF 제거
        if content.endswith(b"\r\n"):
            content = content[:-2]

        head_text = head.decode("iso-8859-1", errors="replace")
        disp = ""
        ctype = None
        for line in head_text.split("\r\n"):
            if line.lower().startswith("content-disposition:"):
                disp = line
            elif line.lower().startswith("content-type:"):
                ctype = line.split(":",1)[1].strip()

        if 'name="image"' in disp:
            m = re.search(r'filename="([^"]+)"', disp)
            if m:
                filename = os.path.basename(m.group(1))
                _, ext = os.path.splitext(filename)
                if not ext:
                    ext = sniff_image_ext(content, ctype)
            else:
                ext = sniff_image_ext(content, ctype)
                filename = f"upload_{nowstamp()}{ext}"

            save_path = IMAGE_DIR / filename
            with open(save_path, "wb") as imgf:
                imgf.write(content)
            saved_path = str(save_path)
            break

    return saved_path

def handle_client(conn: socket.socket, addr):
    conn.settimeout(10)
    buf = bytearray()

    # 1) 헤더까지 읽기
    while True:
        chunk = conn.recv(READ_CHUNK)
        if not chunk: break
        buf += chunk
        if buf.find(CRLF2) >= 0: break

    if not buf:
        conn.close()
        return

    # 2) 헤더/바디 분리 + 헤더 파싱
    sep = buf.find(CRLF2)
    head = bytes(buf[:sep])
    body = bytes(buf[sep+4:])

    req_line, headers = parse_headers(head)

    # 3) Content-Length만큼 바디 나머지 읽기
    clen = int(headers.get("content-length", "0") or 0)
    missing = clen - len(body)
    while missing > 0:
        chunk = conn.recv(min(READ_CHUNK, missing))
        if not chunk: break
        body += chunk
        missing -= len(chunk)

    # 4) 실습1: 원문 요청 저장
    raw_request = head + CRLF2 + body
    saved_bin = save_raw_request(raw_request)
    print(f"[+] saved request: {saved_bin}")
    print(f"    {req_line}")

    # 5) 실습2: 멀티파트 이미지 추출
    saved_img = None
    ctype = headers.get("content-type", "")
    if "multipart/form-data" in ctype:
        m = re.search(r'boundary="?([^";]+)"?', ctype, flags=re.IGNORECASE)
        if m:
            boundary = m.group(1).encode("ascii", errors="ignore")
            saved_img = extract_multipart_image(body, boundary)
            if saved_img:
                print(f"[+] saved image:   {saved_img}")

    # 6) 간단한 JSON 응답
    resp_body = (
        "{"
        f"\"status\":\"ok\", \"saved_bin\":\"{saved_bin}\""
        + (f", \"saved_image\":\"{saved_img}\"" if saved_img else "")
        + "}"
    ).encode("utf-8")

    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Connection: close\r\n"
        b"Content-Length: " + str(len(resp_body)).encode() + b"\r\n\r\n"
        + resp_body
    )

    try:
        conn.sendall(resp)
    finally:
        conn.close()

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(BACKLOG)
        print(f"* Listening on {HOST}:{PORT} ...")
        while True:
            conn, addr = s.accept()
            handle_client(conn, addr)

if __name__ == "__main__":
    main()
