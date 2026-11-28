"""Bounded local extraction of untrusted, already-authorized attachment bytes."""

import base64
import codecs
import ctypes
import fcntl
import io
import itertools
import json
import math
import os
import posixpath
import re
import resource
import signal
import stat
import struct
import subprocess
import sys
import wave
import xml.etree.ElementTree as ET
import zipfile
import zlib
from urllib.parse import unquote, urlsplit


MAX_BYTES = 8 * 1024 * 1024
MAX_PDF_PAGE_BYTES = 32 * 1024 * 1024
MAX_VIDEO_WINDOW_BYTES = 32 * 1024 * 1024
TEXT_LIMIT = 12_000
DOCUMENT_TEXT_LIMIT = 16 * 1024 * 1024
FRAME_OCR_TEXT_LIMIT = 4_000
SPEECH_SECONDS = 45
MAX_SPEECH_START = 3600
SPEECH_SAMPLE_RATE = 16_000
VIDEO_SEGMENT_SECONDS = 45
VIDEO_SUBTITLE_INPUT_LIMIT = 512 * 1024
VIDEO_SUBTITLE_CUES = 64
STICKER_FRAME_LIMIT = 192 * 1024
STICKER_SAMPLE_COUNT = 4
PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
TEXT_SUBTITLE_CODECS = ('mov_text', 'subrip', 'text', 'webvtt')
MOV_TRACK_OPTIONS = ['-enable_drefs', '0', '-use_absolute_path', '0']
MOV_INPUT = ['-protocol_whitelist', 'file,pipe', '-f', 'mov', *MOV_TRACK_OPTIONS]
PDF_TEXT_PAGES = 30
PDF_OCR_PAGES = 2
PDF_OCR_EDGE = 1600
PDF_JPEG_LIMIT = 768 * 1024
MAX_PDF_PAGE = 500
MAX_PDF_PAGES_PER_READ = 2
OFFICE_IMAGES_PER_PAGE = 2
MAX_OFFICE_IMAGE_PAGE = 64
OFFICE_IMAGE_SOURCE_LIMIT = 4 * 1024 * 1024
OFFICE_IMAGE_PREVIEW_LIMIT = 512 * 1024
WORD = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
SHEET = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
RELATION = '{http://schemas.openxmlformats.org/package/2006/relationships}'
DOCUMENT_RELATION = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
RELATION_ID = '{' + DOCUMENT_RELATION + '}id'
IMAGE_EMBED = '{' + DOCUMENT_RELATION + '}embed'
DRAWING = '{http://schemas.openxmlformats.org/drawingml/2006/main}'
WORD_DRAWING = '{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}'
WORD_PICTURE = '{http://schemas.openxmlformats.org/drawingml/2006/picture}'
SHEET_DRAWING = '{http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing}'
COMPATIBILITY = '{http://schemas.openxmlformats.org/markup-compatibility/2006}'
CONTENT_TYPES = '{http://schemas.openxmlformats.org/package/2006/content-types}'
OFFICE_PREFIX = 'application/vnd.openxmlformats-officedocument.'
OFFICE_MAIN = {'docx': ('word/document.xml', 'wordprocessingml.document.main+xml', 'document', WORD),
               'xlsx': ('xl/workbook.xml', 'spreadsheetml.sheet.main+xml', 'workbook', SHEET)}
OFFICE_MAIN_RELATIONS = {'http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument',
                         'http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument'}
ACTIVE_OFFICE_PART = re.compile(r'macro|vba|activex|oleobject|embedding|externallink|externalconnection|'
                               r'querytable|webextension|customui|printersettings|attachedtemplate|altchunk', re.I)
ACTIVE_OFFICE_TAGS = {'object', 'control', 'oleObject', 'altChunk', 'instrText', 'fldSimple', 'externalReference',
                      'externalReferences', 'externalData', 'ddeLink', 'connection', 'queryTable', 'webExtension'}
OFFICE_FORMULAS = {'ABS', 'AND', 'AVERAGE', 'COUNT', 'COUNTA', 'IF', 'IFERROR', 'INT', 'MAX', 'MIN', 'NOT', 'OR',
                   'ROUND', 'ROUNDDOWN', 'ROUNDUP', 'SUM', 'SUMIF', 'SUMIFS'}
COMMANDS = {'ocr': '/usr/bin/tesseract', 'pdf': '/usr/bin/pdftotext', 'pdf_page': '/usr/bin/pdftoppm',
            'probe': '/usr/bin/ffprobe', 'frame': '/usr/bin/ffmpeg'}
PARENT = os.getpid()


def terminated_with_parent():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != PARENT:
        os._exit(2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def run(tool, args, *, input_data=None, fd=None, timeout=3, binary=None):
    command = binary or COMMANDS[tool]
    if not os.path.isfile(command):
        raise FileNotFoundError
    return subprocess.run([command, *args], input=input_data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                          pass_fds=() if fd is None else (fd,),
                          preexec_fn=terminated_with_parent,
                          env={'LANG': 'C.UTF-8', 'OMP_THREAD_LIMIT': '1'}).stdout


def safe_text(value):
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]', '', value)


def extracted(value, method, truncated=False, limit=TEXT_LIMIT):
    value = safe_text(value).strip()
    return {'state': 'ready' if value else 'no_text', 'method': method,
            'text': value[:limit], 'truncated': truncated or len(value) > limit}


def image_ocr(data, *, timeout=3, limit=TEXT_LIMIT):
    value = run('ocr', ['stdin', 'stdout', '-l', 'chi_sim+eng', '--psm', '11'], input_data=data, timeout=timeout)
    return extracted(value.decode('utf-8'), 'ocr', limit=limit)


def pdf_range(first, last):
    return ['-f', str(first), '-l', str(last)]


def pdf_page_image(data, number, jpeg=False, *, fd=None):
    image_options = ['-jpeg', '-jpegopt', 'quality=82,optimize=y'] if jpeg else ['-gray', '-hide-annotations']
    source = '-' if fd is None else f'/proc/self/fd/{fd}'
    pixels = run('pdf_page', [*pdf_range(number, number), '-scale-to', str(PDF_OCR_EDGE),
                             *image_options, '-singlefile', source], input_data=data, fd=fd, timeout=2)
    if jpeg:
        if not pixels.startswith(b'\xff\xd8\xff') or len(pixels) > PDF_JPEG_LIMIT:
            raise ValueError
    elif not pixels.startswith(b'P5\n') or len(pixels) > PDF_OCR_EDGE * PDF_OCR_EDGE + 1024:
        raise ValueError
    return pixels


def pdf_ocr_text(pixels):
    value = run('ocr', ['stdin', 'stdout', '-l', 'chi_sim+eng', '--psm', '3'], input_data=pixels, timeout=2)
    return safe_text(value.decode('utf-8')).strip()


def pdf_text(data):
    raw = run('pdf', [*pdf_range(1, PDF_TEXT_PAGES), '-enc', 'UTF-8', '-', '-'], input_data=data).decode('utf-8')
    pages = raw.split('\f')
    if not pages[-1].strip():
        pages.pop()
    pages = [safe_text(page).strip() for page in pages[:PDF_TEXT_PAGES]]
    missing = [index for index, page in enumerate(pages) if not page]
    scans = []
    for index in missing[:PDF_OCR_PAGES]:
        try:
            pages[index] = pdf_ocr_text(pdf_page_image(data, index + 1))
            state = 'ready' if pages[index] else 'no_text'
        except FileNotFoundError:
            state = 'unavailable'
        except subprocess.TimeoutExpired:
            state = 'timed_out'
        except (ValueError, OSError, subprocess.CalledProcessError):
            state = 'unsafe_or_invalid'
        scans.append({'page': index + 1, 'state': state})
    method = 'pdf_ocr' if any(scan['state'] == 'ready' for scan in scans) else 'pdf'
    result = {**extracted('\n\n'.join(page for page in pages if page), method), 'pageLimit': PDF_TEXT_PAGES}
    if scans:
        result['pdfOcr'] = {'pages': scans, 'unattempted': len(missing) - len(scans)}
    return result


def pdf_selected_page(fd, number, mode):
    wants_image = mode != 'text'
    wants_text = mode != 'image'
    text_value = ''
    text_state = 'no_text'
    method = 'pdf'
    if wants_text:
        try:
            raw = run('pdf', [*pdf_range(number, number), '-enc', 'UTF-8', f'/proc/self/fd/{fd}', '-'], fd=fd)
            text_value = safe_text(raw.decode('utf-8')).strip()
        except FileNotFoundError:
            text_state = 'unavailable'
        except subprocess.TimeoutExpired:
            text_state = 'timed_out'
        except (ValueError, OSError, subprocess.CalledProcessError):
            text_state = 'unsafe_or_invalid'
        if text_value and not wants_image:
            return extracted(text_value, method)
    raster = None
    image_state = 'ready'
    try:
        raster = pdf_page_image(None, number, jpeg=wants_image, fd=fd)
    except FileNotFoundError:
        image_state = 'unavailable'
    except subprocess.TimeoutExpired:
        image_state = 'timed_out'
    except (ValueError, OSError, subprocess.CalledProcessError):
        image_state = 'unsafe_or_invalid'
    if raster is not None and wants_text and not text_value:
        method = 'pdf_ocr'
        try:
            text_value = pdf_ocr_text(raster)
            text_state = 'no_text'
        except FileNotFoundError:
            text_state = 'unavailable'
        except subprocess.TimeoutExpired:
            text_state = 'timed_out'
        except (ValueError, OSError, subprocess.CalledProcessError):
            text_state = 'unsafe_or_invalid'
    elif wants_text and not text_value and text_state == 'no_text':
        text_state = image_state

    result = extracted(text_value, method) if wants_text else {'state': image_state, 'method': 'pdf_page'}
    if wants_text and not text_value:
        result['state'] = text_state
    if wants_image:
        result['pageRenderState'] = image_state
        if raster is not None:
            result['pageImage'] = base64.b64encode(raster).decode('ascii')
    return result


def checked_zip(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    entries = archive.infolist()
    names = set()
    if len(entries) > 600 or sum(item.file_size for item in entries) > 16 * 1024 * 1024:
        raise ValueError
    for item in entries:
        name = item.filename
        if (not name or len(name) > 300 or name.startswith('/') or '\\' in name or ':' in name
                or '..' in name.split('/') or name in names or item.flag_bits & 1
                or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or item.file_size > 8 * 1024 * 1024
                or item.file_size > max(32_768, 160 * item.compress_size)
                or 'vbaproject' in name.lower() or name.lower().endswith(('.bin', '.exe', '.dll'))):
            raise ValueError
        names.add(name)
    if '[Content_Types].xml' not in names:
        raise ValueError
    return archive


def xml(archive, name):
    with archive.open(name) as handle:
        raw = handle.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024 or b'\x00' in raw or re.search(rb'<!\s*(?:DOCTYPE|ENTITY)\b', raw, re.IGNORECASE):
        raise ValueError
    return ET.fromstring(raw.decode('utf-8-sig'))


def office_target(base, raw_target):
    target = urlsplit(raw_target)
    path = unquote(target.path, errors='strict')
    if (raw_target.strip() != raw_target or re.search(r'[\x00-\x1f\x7f]', raw_target)
            or not path or target.scheme or target.netloc or target.query or path.startswith('//')
            or re.search(r'[\\:\x00-\x1f\x7f]', path)):
        raise ValueError
    return posixpath.normpath(path[1:] if path.startswith('/') else posixpath.join(base, path))


def office_relationships(root, name, names):
    if root.tag != RELATION + 'Relationships' or posixpath.basename(posixpath.dirname(name)) != '_rels':
        raise ValueError
    base = posixpath.dirname(posixpath.dirname(name))
    main = []
    for item in root:
        relation_type = item.get('Type', '')
        if (item.tag != RELATION + 'Relationship' or not item.get('Id') or not relation_type
                or item.get('TargetMode', 'Internal') != 'Internal' or ACTIVE_OFFICE_PART.search(relation_type)):
            raise ValueError
        part = office_target(base, item.get('Target', ''))
        if part not in names:
            raise ValueError
        if relation_type in OFFICE_MAIN_RELATIONS:
            main.append(part)
    return main


def inspect_office_package(archive, operation):
    main, main_mime, root_tag, namespace = OFFICE_MAIN[operation]
    names = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
    manifest = xml(archive, '[Content_Types].xml')
    if manifest.tag != CONTENT_TYPES + 'Types':
        raise ValueError
    overrides, defaults = {}, {}
    for part in manifest:
        mime = part.get('ContentType', '')
        if not mime or ACTIVE_OFFICE_PART.search(mime):
            raise ValueError
        if part.tag == CONTENT_TYPES + 'Override':
            name = part.get('PartName', '')
            if not name.startswith('/') or name[1:] not in names or name[1:] in overrides:
                raise ValueError
            overrides[name[1:]] = mime
        elif part.tag == CONTENT_TYPES + 'Default':
            extension = part.get('Extension', '').lower()
            if not extension or extension in defaults:
                raise ValueError
            defaults[extension] = mime
        else:
            raise ValueError
    if overrides.get(main) != OFFICE_PREFIX + main_mime or '_rels/.rels' not in names:
        raise ValueError
    if len({name.rstrip('/').casefold() for name in archive.namelist()}) != len(archive.infolist()):
        raise ValueError
    image_types = {'png': ('image/png', (b'\x89PNG\r\n\x1a\n',)),
                   'jpg': ('image/jpeg', (b'\xff\xd8\xff',)), 'jpeg': ('image/jpeg', (b'\xff\xd8\xff',)),
                   'gif': ('image/gif', (b'GIF87a', b'GIF89a'))}
    for entry in archive.infolist():
        name = entry.filename
        extension = name.rsplit('.', 1)[-1].lower()
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if (entry.orig_filename != name or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                or '\x00' in name or re.search(r'[\x01-\x1f\x7f?#]', name) or ACTIVE_OFFICE_PART.search(name)
                or any(part in ('', '.') for part in name.rstrip('/').split('/'))
                or (mode == stat.S_IFDIR and not entry.is_dir())):
            raise ValueError
        if entry.is_dir() and entry.file_size == 0:
            continue
        if name == '[Content_Types].xml':
            continue
        mime = overrides.get(name, defaults.get(extension, ''))
        if extension in image_types:
            image_mime, signatures = image_types[extension]
            if mime != image_mime or not archive.read(entry).startswith(signatures):
                raise ValueError
        elif extension in ('xml', 'rels') and (mime == 'application/xml' or mime.endswith('+xml')):
            root = xml(archive, name)
            if extension == 'rels':
                relations = office_relationships(root, name, names)
                if relations != ([main] if name == '_rels/.rels' else []):
                    raise ValueError
                continue
            strict = namespace.replace('http://schemas.openxmlformats.org/', 'http://purl.oclc.org/ooxml/').replace('/2006/', '/')
            if name == main and root.tag not in (namespace + root_tag, strict + root_tag):
                raise ValueError
            for node in root.iter():
                tag = node.tag.rsplit('}', 1)[-1]
                if tag in ACTIVE_OFFICE_TAGS:
                    raise ValueError
                if tag in ('f', 'formula', 'formula1', 'formula2', 'definedName') and operation == 'xlsx':
                    formula = node.text or ''
                    calls = re.findall(r'([\w.]+)\s*\(', formula.upper())
                    if any(char in formula for char in '[]|') or any(call not in OFFICE_FORMULAS for call in calls):
                        raise ValueError
        else:
            raise ValueError
    return {'state': 'ready'}


def document_text_page(chunks, method, offset):
    if not 0 <= offset < DOCUMENT_TEXT_LIMIT:
        raise ValueError
    limit = min(offset + TEXT_LIMIT, DOCUMENT_TEXT_LIMIT)
    position = 0
    parts = []
    for chunk in chunks:
        text = safe_text(chunk)
        start = position
        position += len(text)
        if position > offset and start < limit:
            parts.append(text[max(0, offset - start):limit - start])
        if position > limit:
            break
    if position < offset:
        return {'state': 'out_of_range'}
    end = min(position, limit)
    text = ''.join(parts)
    limited = position > limit and limit == DOCUMENT_TEXT_LIMIT
    return {'state': 'ready' if text.strip() else 'no_text', 'method': method,
            'text': text, 'truncated': position > end,
            'documentPage': {'startOffset': offset, 'endOffset': end,
                             'nextOffset': end if position > end and not limited else None,
                             **({'sourceTextLimited': True} if limited else {})}}


def word_paragraphs(archive):
    root = xml(archive, 'word/document.xml')
    if root.tag != WORD + 'document':
        raise ValueError
    for paragraph in root.iter(WORD + 'p'):
        yield ''.join(node.text or '' for node in paragraph.iter(WORD + 't'))


def word_page(archive, offset):
    def chunks():
        for index, paragraph in enumerate(word_paragraphs(archive)):
            if index:
                yield '\n'
            yield paragraph
    return document_text_page(chunks(), 'docx', offset)


def package_links(archive, names, part, kind):
    base, filename = posixpath.split(part)
    linked = posixpath.join(base, '_rels', filename + '.rels')
    if linked not in names:
        return {}
    root = xml(archive, linked)
    if root.tag != RELATION + 'Relationships':
        raise ValueError
    seen, targets = set(), {}
    for item in root:
        identifier = item.get('Id')
        if item.tag != RELATION + 'Relationship' or not identifier or identifier in seen:
            raise ValueError
        seen.add(identifier)
        if item.get('Type') != DOCUMENT_RELATION + '/' + kind or item.get('TargetMode', 'Internal') != 'Internal':
            continue
        raw_target = item.get('Target', '')
        if '#' in raw_target:
            continue
        try:
            target = office_target(base, raw_target)
        except (ValueError, UnicodeError):
            continue
        if target in names:
            targets[identifier] = target
    return targets


def hidden_property(property_node, attribute):
    return property_node is not None and property_node.get(attribute, '0').lower() in ('1', 'true', 'on')


def drawing_picture(picture, namespace, targets, location):
    properties = picture.find(namespace + 'nvPicPr/' + namespace + 'cNvPr')
    if hidden_property(properties, 'hidden'):
        return
    fill = picture.find(namespace + 'blipFill')
    if fill is None:
        return
    blip = fill.find(DRAWING + 'blip')
    if blip is None:
        return
    crop = fill.find(DRAWING + 'srcRect')
    cropped = crop is not None and any(crop.get(edge, '0') not in ('0', '0%') for edge in ('l', 't', 'r', 'b'))
    target = targets.get(blip.get(IMAGE_EMBED))
    return location, target, 'cropped' if cropped else None


def word_pictures(archive, names):
    part = 'word/document.xml'
    root = xml(archive, part)
    body = root.find(WORD + 'body')
    if root.tag != WORD + 'document' or body is None:
        raise ValueError
    targets = package_links(archive, names, part, 'image')
    paragraph = 0
    stack = [(body, None)]
    while stack:
        node, position = stack.pop()
        if node.tag in (WORD + 'del', WORD + 'moveFrom', COMPATIBILITY + 'AlternateContent'):
            continue
        if node.tag == WORD + 'r' and any(prop is not None and prop.get(WORD + 'val', '1').lower() not in ('0', 'false', 'off')
                                        for prop in (node.find(WORD + 'rPr/' + WORD + tag) for tag in ('vanish', 'webHidden'))):
            continue
        if node.tag == WORD + 'p':
            paragraph += 1
            position = paragraph
        if node.tag == WORD + 'drawing' and position is not None:
            for anchor in node:
                if anchor.tag not in (WORD_DRAWING + 'inline', WORD_DRAWING + 'anchor') or hidden_property(anchor.find(WORD_DRAWING + 'docPr'), 'hidden'):
                    continue
                for picture in anchor.iter(WORD_PICTURE + 'pic'):
                    item = drawing_picture(picture, WORD_PICTURE, targets, {'paragraph': position})
                    if item is not None:
                        yield item
            continue
        stack.extend((child, position) for child in reversed(node))


def anchor_cell(anchor):
    marker = anchor.find(SHEET_DRAWING + 'from')
    if marker is None:
        return None
    col = marker.findtext(SHEET_DRAWING + 'col', '')
    row = marker.findtext(SHEET_DRAWING + 'row', '')
    if not re.fullmatch(r'\d{1,5}', col) or not re.fullmatch(r'\d{1,7}', row) or int(col) >= 16384 or int(row) >= 1048576:
        return None
    index = int(col) + 1
    letters = ''
    while index:
        index, remainder = divmod(index - 1, 26)
        letters = chr(65 + remainder) + letters
    return letters + str(int(row) + 1)


def sheet_pictures(archive, names):
    root = xml(archive, 'xl/workbook.xml')
    if root.tag != SHEET + 'workbook':
        raise ValueError
    sheets = package_links(archive, names, 'xl/workbook.xml', 'worksheet')
    for sheet in root.iter(SHEET + 'sheet'):
        if sheet.get('state', 'visible') != 'visible':
            continue
        part = sheets.get(sheet.get(RELATION_ID))
        if part is None:
            continue
        worksheet = xml(archive, part)
        if worksheet.tag != SHEET + 'worksheet':
            continue
        drawings = package_links(archive, names, part, 'drawing')
        for reference in worksheet.findall(SHEET + 'drawing'):
            drawing = drawings.get(reference.get(RELATION_ID))
            if drawing is None:
                continue
            root_drawing = xml(archive, drawing)
            if root_drawing.tag != SHEET_DRAWING + 'wsDr':
                continue
            targets = package_links(archive, names, drawing, 'image')
            for anchor in root_drawing:
                if anchor.tag not in (SHEET_DRAWING + 'oneCellAnchor', SHEET_DRAWING + 'twoCellAnchor', SHEET_DRAWING + 'absoluteAnchor'):
                    continue
                picture = anchor.find(SHEET_DRAWING + 'pic')
                if picture is None:
                    continue
                cell = anchor_cell(anchor)
                location = {'sheet': safe_text(sheet.get('name', ''))[:120]}
                if cell is not None:
                    location['cell'] = cell
                item = drawing_picture(picture, SHEET_DRAWING, targets, location)
                if item is not None:
                    yield item


def office_image(archive, location, target, problem, mode):
    if problem:
        return {**location, 'state': 'unsupported', 'reason': problem}
    if target is None:
        return {**location, 'state': 'unavailable', 'reason': 'embedded_image_missing'}
    suffix = posixpath.splitext(target)[1].lower()
    codecs = {'.png': ('png_pipe', b'\x89PNG\r\n\x1a\n'),
              '.jpg': ('jpeg_pipe', b'\xff\xd8\xff'), '.jpeg': ('jpeg_pipe', b'\xff\xd8\xff')}
    if suffix not in codecs:
        return {**location, 'state': 'unsupported', 'reason': 'image_format'}
    if archive.getinfo(target).file_size > OFFICE_IMAGE_SOURCE_LIMIT:
        return {**location, 'state': 'over_limit'}
    demuxer, signature = codecs[suffix]
    try:
        raw = archive.read(target)
        if not raw.startswith(signature):
            raise ValueError
        # Decode exactly one raster image and strip its original metadata.
        preview = run('frame', ['-hide_banner', '-loglevel', 'error', '-xerror', '-nostdin', '-filter_threads', '1',
                                 '-protocol_whitelist', 'pipe', '-threads', '1', '-max_pixels', '16000000',
                                 '-f', demuxer, '-i', 'pipe:0', '-map', '0:v:0', '-frames:v', '1', '-map_metadata', '-1',
                                 '-vf', "scale='min(1600,iw)':'min(1600,ih)':force_original_aspect_ratio=decrease",
                                 '-c:v', 'mjpeg', '-q:v', '3', '-threads', '1', '-f', 'image2pipe', 'pipe:1'],
                      input_data=raw, timeout=2)
        if len(preview) > OFFICE_IMAGE_PREVIEW_LIMIT:
            return {**location, 'state': 'over_limit'}
        if not preview.startswith(b'\xff\xd8\xff') or not preview.endswith(b'\xff\xd9'):
            raise ValueError
        result = {**location, 'state': 'ready'}
        if mode != 'image':
            try:
                text = image_ocr(preview, timeout=2, limit=FRAME_OCR_TEXT_LIMIT)
            except FileNotFoundError:
                text = {'state': 'unavailable'}
            except subprocess.TimeoutExpired:
                text = {'state': 'timed_out'}
            except (ValueError, OSError, subprocess.CalledProcessError):
                text = {'state': 'unsafe_or_invalid'}
            if mode == 'ocr':
                return {**location, **text}
            result['ocr'] = text
        result['base64'] = base64.b64encode(preview).decode('ascii')
        return result
    except FileNotFoundError:
        return {**location, 'state': 'unavailable'}
    except subprocess.TimeoutExpired:
        return {**location, 'state': 'timed_out'}
    except (ValueError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile, zlib.error):
        return {**location, 'state': 'unsafe_or_invalid'}


def office_image_page(archive, operation, page, mode):
    names = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
    start = (page - 1) * OFFICE_IMAGES_PER_PAGE
    pictures = word_pictures(archive, names) if operation == 'docx' else sheet_pictures(archive, names)
    try:
        selected = list(itertools.islice(pictures, start, start + OFFICE_IMAGES_PER_PAGE + 1))
        more = len(selected) > OFFICE_IMAGES_PER_PAGE
        state = 'ready' if selected else 'out_of_range' if page > 1 else 'none'
        return {'page': page, 'state': state, 'nextPage': page + 1 if more and page < MAX_OFFICE_IMAGE_PAGE else None,
                **({'sourceLimited': True} if more and page == MAX_OFFICE_IMAGE_PAGE else {}),
                'items': [{'index': index, **office_image(archive, *item, mode)}
                          for index, item in enumerate(selected[:OFFICE_IMAGES_PER_PAGE], start + 1)]}
    except (ValueError, OSError, KeyError, RuntimeError, ET.ParseError, zipfile.BadZipFile, zlib.error):
        return {'page': page, 'state': 'unsafe_or_invalid', 'nextPage': None, 'items': []}


def workbook_parts(archive):
    root = xml(archive, 'xl/workbook.xml')
    if root.tag != SHEET + 'workbook':
        raise ValueError
    rels = xml(archive, 'xl/_rels/workbook.xml.rels')
    sheets = {}
    for item in rels.iter(RELATION + 'Relationship'):
        target = (item.get('Target') or '').removeprefix('/xl/')
        if item.get('TargetMode') != 'External' and (item.get('Type') or '').endswith('/worksheet'):
            if re.fullmatch(r'worksheets/[A-Za-z0-9_.-]+\.xml', target):
                sheets[item.get('Id')] = 'xl/' + target
    shared = []
    if 'xl/sharedStrings.xml' in archive.namelist():
        strings = xml(archive, 'xl/sharedStrings.xml')
        shared = [''.join(node.text or '' for node in item.iter(SHEET + 't')) for item in strings.iter(SHEET + 'si')]
    return root, sheets, shared


def cached_cell_value(cell, shared):
    value = cell.findtext(SHEET + 'v') or ''
    if cell.get('t') == 's':
        return shared[int(value)] if re.fullmatch(r'\d{1,8}', value) and int(value) < len(shared) else ''
    if cell.get('t') == 'inlineStr':
        return ''.join(node.text or '' for node in cell.iter(SHEET + 't'))
    if not value and cell.find(SHEET + 'f') is not None:
        return '[公式无缓存值]'
    return value


def sheet_text(archive):
    root, sheets, shared = workbook_parts(archive)
    lines = []
    length = 0
    for sheet in root.iter(SHEET + 'sheet'):
        target = sheets.get(sheet.get(RELATION_ID))
        if not target:
            continue
        lines.append('[' + (sheet.get('name') or '')[:120] + ']')
        for row in xml(archive, target).iter(SHEET + 'row'):
            cells = []
            for cell in row.findall(SHEET + 'c')[:64]:
                value = cached_cell_value(cell, shared)
                if value:
                    label = cell.get('r') or ''
                    cells.append((label[:12] + ' ' + value[:512]).strip())
            if cells:
                line = '\t'.join(cells)
                lines.append(line)
                length += len(line) + 1
                if length >= TEXT_LIMIT:
                    return extracted('\n'.join(lines), 'xlsx', True)
    return extracted('\n'.join(lines), 'xlsx')


def sheet_page(archive, offset):
    root, sheets, shared = workbook_parts(archive)

    def chunks():
        started = False
        for sheet in root.iter(SHEET + 'sheet'):
            target = sheets.get(sheet.get(RELATION_ID))
            if not target:
                continue
            worksheet = xml(archive, target)
            if worksheet.tag != SHEET + 'worksheet':
                raise ValueError
            if started:
                yield '\n'
            yield '[' + (sheet.get('name') or '')[:120] + ']'
            started = True
            for row in worksheet.iter(SHEET + 'row'):
                first = True
                for cell in row.iterfind(SHEET + 'c'):
                    value = cached_cell_value(cell, shared)
                    if not value:
                        continue
                    yield '\n' if first else '\t'
                    first = False
                    label = (cell.get('r') or '')[:12].strip()
                    if label:
                        yield label + ' '
                    yield value

    return document_text_page(chunks(), 'xlsx', offset)


def compound_stream(archive, name):
    expected = archive.get_size(name)
    if not 0 < expected <= MAX_BYTES:
        raise ValueError
    with archive.openstream(name) as stream:
        value = stream.read()
    if len(value) != expected:
        raise ValueError
    return value


def word_field_results(chunks):
    fields = []
    hidden = 0
    breaks = str.maketrans('\r\x07\x0b\x0c', '\n\t\n\n')
    for text in chunks:
        visible = []
        for char in text:
            if char == '\x13':
                fields.append(False)
                hidden += 1
            elif char == '\x14' and fields and not fields[-1]:
                fields[-1] = True
                hidden -= 1
            elif char == '\x15' and fields:
                hidden -= not fields.pop()
            elif hidden == 0:
                visible.append(char)
        yield ''.join(visible).translate(breaks)


def legacy_word(archive, document_offset):
    word = compound_stream(archive, 'WordDocument')
    signature, version = struct.unpack_from('<HH', word)
    if signature != 0xA5EC:
        raise ValueError
    flags, = struct.unpack_from('<H', word, 10)
    if version not in (0x00C1, 0x00D9, 0x0101, 0x010C, 0x0112) or flags & 0x0100:
        return {'state': 'unsupported'}
    # FibBase, FibRgW97 and FibRgLw97 precede the offset/length pairs in FibRgFcLcb97.
    if struct.unpack_from('<H', word, 32)[0] != 14 or struct.unpack_from('<H', word, 62)[0] != 22:
        raise ValueError
    used, = struct.unpack_from('<I', word, 64)
    main_chars, = struct.unpack_from('<i', word, 76)
    pairs, = struct.unpack_from('<H', word, 152)
    fib_end = 154 + 8 * pairs + 2
    if not 34 <= pairs <= 0x00B7 or not fib_end <= used <= len(word) or not 0 <= main_chars <= MAX_BYTES:
        raise ValueError
    start, size = struct.unpack_from('<II', word, 154 + 8 * 33)
    table = compound_stream(archive, '1Table' if flags & 0x0200 else '0Table')
    if size < 5 or start + size > len(table):
        raise ValueError
    clx = memoryview(table)[start:start + size]
    offset = 0
    while offset < size and clx[offset] == 1:
        offset += 3 + struct.unpack_from('<H', clx, offset + 1)[0]
    if offset + 5 > size or clx[offset] != 2:
        raise ValueError
    pcd_size, = struct.unpack_from('<I', clx, offset + 1)
    if pcd_size != size - offset - 5 or pcd_size < 4 or (pcd_size - 4) % 12:
        raise ValueError
    pcd = clx[offset + 5:]
    pieces = (pcd_size - 4) // 12
    records = 4 * (pieces + 1)
    if struct.unpack_from('<i', pcd)[0] != 0 or struct.unpack_from('<i', pcd, records - 4)[0] < main_chars:
        raise ValueError
    scan_end = main_chars if document_offset is not None else min(main_chars, 4 * TEXT_LIMIT)

    def text_pieces():
        decoder = codecs.getincrementaldecoder('utf-16-le')(errors='replace')
        for index in range(pieces):
            begin, end = struct.unpack_from('<ii', pcd, 4 * index)
            if begin >= scan_end:
                break
            packed, = struct.unpack_from('<I', pcd, records + 8 * index + 2)
            compressed = bool(packed & 0x40000000)
            position = packed & 0x3FFFFFFF
            if compressed:
                if position % 2:
                    raise ValueError
                position //= 2
                yield decoder.decode(b'', final=True)
                decoder.reset()
            stride = 1 if compressed else 2
            if not 0 <= begin < end or packed & 0x80000000 or not fib_end <= position <= used - stride * (end - begin):
                raise ValueError
            stop = position + stride * (min(end, scan_end) - begin)
            for start_byte in range(position, stop, 16_384):
                chunk = word[start_byte:min(start_byte + 16_384, stop)]
                yield chunk.decode('cp1252', errors='replace') if compressed else decoder.decode(chunk)
        yield decoder.decode(b'', final=True)

    visible = word_field_results(text_pieces())
    if document_offset is not None:
        return document_text_page(visible, 'doc', document_offset)
    return extracted(''.join(visible), 'doc', scan_end < main_chars)


def legacy_sheet(archive, xlrd, document_offset):
    contents = compound_stream(archive, 'Workbook')
    record_id, length, version, kind = struct.unpack_from('<HHHH', contents)
    if record_id != 0x0809 or length < 4 or kind != 5:
        raise ValueError
    if version != 0x0600:
        return {'state': 'unsupported'}
    if not workbook_globals_safe(contents):
        return {'state': 'unsupported'}
    with open(os.devnull, 'w') as diagnostics:
        book = xlrd.open_workbook(file_contents=contents, logfile=diagnostics, on_demand=True, ragged_rows=True)
        try:
            if document_offset is not None:
                return document_text_page(legacy_sheet_chunks(book, xlrd), 'xls', document_offset)
            return legacy_sheet_values(book, xlrd)
        finally:
            book.release_resources()


def workbook_globals_safe(contents):
    offset = 0
    while offset + 4 <= len(contents):
        record_id, size = struct.unpack_from('<HH', contents, offset)
        start = offset + 4
        offset = start + size
        if offset > len(contents):
            raise ValueError
        if record_id == 0x002F:  # FilePass
            return False
        if record_id == 0x0085:  # BoundSheet8
            if size < 8:
                raise ValueError
            if contents[start + 5] in (1, 6):   # XLM macro sheet or VBA module
                return False
        if record_id == 0x000A:  # EOF of the workbook globals
            if size != 0:
                raise ValueError
            return True
    raise ValueError


def legacy_cell_text(book, xlrd, sheet, row, col, value):
    kind = sheet.cell_type(row, col)
    if kind == xlrd.XL_CELL_DATE:
        return xlrd.xldate_as_datetime(value, book.datemode).isoformat()
    if kind == xlrd.XL_CELL_BOOLEAN:
        return 'TRUE' if value else 'FALSE'
    if kind == xlrd.XL_CELL_ERROR:
        return xlrd.error_text_from_code.get(value, '#ERROR')
    return str(int(value) if isinstance(value, float) and value.is_integer() else value)


def legacy_sheet_chunks(book, xlrd):
    for index in range(book.nsheets):
        sheet = book.sheet_by_index(index)
        if index:
            yield '\n'
        yield '[' + sheet.name[:120] + ']'
        for row in range(sheet.nrows):
            first = True
            for col, value in enumerate(sheet.row_values(row)):
                if value == '':
                    continue
                yield '\n' if first else '\t'
                first = False
                yield xlrd.cellname(row, col) + ' '
                yield legacy_cell_text(book, xlrd, sheet, row, col, value)
        book.unload_sheet(index)


def legacy_sheet_values(book, xlrd):
    column_limit = 64
    lines = []
    length = 0
    truncated = book.nsheets > 32
    for index in range(min(book.nsheets, 32)):
        sheet = book.sheet_by_index(index)
        if sheet.nrows > 1000 or sheet.ncols > column_limit:
            truncated = True
        heading = '[' + sheet.name[:120] + ']'
        for row in range(min(sheet.nrows, 1000)):
            cells = []
            for col, value in enumerate(sheet.row_values(row, 0, column_limit)):
                if value == '':
                    continue
                text = legacy_cell_text(book, xlrd, sheet, row, col, value)
                truncated |= len(text) > 512
                cells.append(f'{xlrd.cellname(row, col)} {text[:512]}')
            if cells:
                if heading:
                    lines.append(heading)
                    length += len(heading) + 1
                    heading = ''
                line = '\t'.join(cells)
                lines.append(line)
                length += len(line) + 1
                if length >= TEXT_LIMIT:
                    return extracted('\n'.join(lines), 'xls', True)
        book.unload_sheet(index)
    return extracted('\n'.join(lines), 'xls', truncated)


def legacy_office(data, operation, modules, document_offset=None):
    if not os.path.isabs(modules) or not os.path.isdir(modules):
        raise FileNotFoundError
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    sys.path.append(modules)
    try:
        import olefile
        import xlrd
    except ImportError as error:
        raise FileNotFoundError from error
    try:
        with olefile.OleFileIO(io.BytesIO(data), raise_defects=olefile.DEFECT_INCORRECT) as archive:
            blocked = {'vba', 'macros', '_vba_project_cur', '_vba_project', 'objectpool', 'encryptedpackage', 'encryptioninfo'}
            if any(part.casefold() in blocked for path in archive.listdir() for part in path):
                return {'state': 'unsupported'}
            if operation == 'doc':
                return legacy_word(archive, document_offset)
            return legacy_sheet(archive, xlrd, document_offset)
    except (struct.error, xlrd.XLRDError, OverflowError) as error:
        raise ValueError from error


def sealed_input(chunks):
    fd = os.memfd_create('wechat-media', os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as handle:
            handle.writelines(chunks)
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        return fd
    except (OSError, ValueError):
        os.close(fd)
        raise


def stdin_chunks(limit):
    size = 0
    while block := sys.stdin.buffer.read(64 * 1024):
        size += len(block)
        if size > limit:
            raise ValueError
        yield block
    if size == 0:
        raise ValueError


def speech_pcm(chunks, demuxer, start):
    options = ['-nostdin', '-v', 'error', '-threads', '1', '-ss', str(start), '-protocol_whitelist', 'fd,pipe', '-f', demuxer]
    if demuxer == 'mov':
        options.extend(['-xerror', *MOV_TRACK_OPTIONS])
    # The decoder reads a small lookahead to distinguish another segment from exact EOF.
    output = ['-map', '0:a:0', '-t', str(SPEECH_SECONDS + 0.01), '-ac', '1',
              '-af', f'aresample={SPEECH_SAMPLE_RATE}:async=1:first_pts=0', '-threads', '1', '-f', 's16le', 'pipe:1']
    fd = sealed_input(chunks)
    try:
        return run('frame', [*options, '-fd', str(fd), '-i', 'fd:', *output], fd=fd, timeout=3)
    finally:
        os.close(fd)


def speech(chunks, binary, model, demuxer, tokens=None, *, start=0, language='auto'):
    if not os.path.isabs(binary) or not os.path.isabs(model) or not os.path.isfile(model) or demuxer not in ('wav', 'ogg', 'mp3', 'flac', 'mov'):
        raise FileNotFoundError
    if tokens and (not os.path.isabs(tokens) or not os.path.isfile(tokens)):
        raise FileNotFoundError
    if not 0 <= start <= MAX_SPEECH_START or language not in ('auto', 'zh'):
        raise ValueError
    method = 'sensevoice' if tokens else 'whisper'
    pcm = speech_pcm(chunks, demuxer, start)
    bytes_per_second = SPEECH_SAMPLE_RATE * 2
    limit = SPEECH_SECONDS * bytes_per_second
    clipped = len(pcm) > limit
    pcm = pcm[:limit]
    next_start = start + SPEECH_SECONDS
    segment = {'startSeconds': start, 'durationSeconds': round(len(pcm) / bytes_per_second, 3),
               'nextStartSeconds': next_start if clipped and next_start <= MAX_SPEECH_START else None}
    if start > 0 and not pcm:
        return {'state': 'out_of_range', 'segment': segment}
    if not any(pcm):
        return {**extracted('', method, clipped), 'segment': segment}
    wav = io.BytesIO()
    with wave.open(wav, 'wb') as stream:
        stream.setparams((1, 2, SPEECH_SAMPLE_RATE, 0, 'NONE', 'not compressed'))
        stream.writeframes(pcm)
    fd = sealed_input((wav.getvalue(),))
    try:
        source = f'/proc/self/fd/{fd}'
        if tokens:
            result = json.loads(run('speech', ['--provider=cpu', '--num-threads=1', '--debug=false',
                                      '--sense-voice-language=zh', '--sense-voice-use-itn=true',
                                      '--tokens=' + tokens, '--sense-voice-model=' + model, source], fd=fd, timeout=26, binary=binary))
            if not isinstance(result, dict) or not isinstance(result.get('text'), str):
                raise ValueError
            text = result['text']
        else:
            text = run('speech', ['-m', model, '-f', source, '-l', language, '-t', '2',
                                  '-ng', '-nt', '-np', '-bo', '1', '-bs', '1', '-nf'], fd=fd, timeout=26, binary=binary).decode('utf-8')
            text = re.sub(r'(?m)^[ \t]*\[BLANK_AUDIO\][ \t]*$', '', text)
        return {**extracted(text, method, clipped), 'segment': segment}
    finally:
        os.close(fd)


def ass_timestamp(value):
    parsed = re.fullmatch(r'(\d{1,3}):([0-5]\d):([0-5]\d)\.(\d{2})', value)
    if not parsed:
        raise ValueError
    hours, minutes, seconds, hundredths = map(int, parsed.groups())
    return hours * 3600 + minutes * 60 + seconds + hundredths / 100


def timed_subtitles(raw, start, end):
    if len(raw) >= VIDEO_SUBTITLE_INPUT_LIMIT:
        return {'state': 'unavailable', 'truncated': True}
    events = raw.decode('utf-8').replace('\r\n', '\n').partition('\n[Events]\n')[2]
    cues = []
    size = 0
    truncated = False
    for line in events.split('\n'):
        if not line.startswith('Dialogue: '):
            continue
        fields = line.split(',', 9)
        if len(fields) != 10:
            raise ValueError
        first, last = ass_timestamp(fields[1]), ass_timestamp(fields[2])
        if last <= start or first >= end or first >= last:
            continue
        text = safe_text(fields[9].replace('\\N', '\n').replace('\\n', '\n').replace('\\h', ' ')).strip()
        if not text:
            continue
        if len(cues) >= VIDEO_SUBTITLE_CUES or size + len(text) > TEXT_LIMIT:
            truncated = True
            break
        cues.append({'startSeconds': max(start, first), 'endSeconds': min(end, last), 'text': text})
        size += len(text) + 1
    return {**extracted('\n'.join(cue['text'] for cue in cues), 'embedded_subtitles', truncated), 'cues': cues}


def video_subtitles(fd, source, streams, duration, segment):
    if segment is None:
        subtitle = next((item for item in streams if item.get('codec_type') == 'subtitle'), {})
        if subtitle.get('codec_name') not in TEXT_SUBTITLE_CODECS:
            return {'state': 'unavailable'}
        index, limit, subtitle_format = '0:s:0', '180', 'webvtt'
    else:
        subtitle = next((item for item in streams if item.get('codec_type') == 'subtitle'
                         and item.get('codec_name') in TEXT_SUBTITLE_CODECS), {})
        number = subtitle.get('index')
        if not isinstance(number, int) or number < 0:
            return {'state': 'unavailable'}
        index, limit, subtitle_format = f'0:{number}', str(segment[1]), 'ass'
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = run('frame', ['-nostdin', '-v', 'error', *MOV_INPUT, '-i', source, '-map', index, '-t', limit,
                            '-fs', str(VIDEO_SUBTITLE_INPUT_LIMIT), '-f', subtitle_format, 'pipe:1'], fd=fd, timeout=2)
        if segment is not None:
            return timed_subtitles(raw, *segment)
        caption = raw.decode('utf-8')
        if not re.search(r'(?m)^\d[\d:.]+ --> \d', caption):
            caption = ''
        return extracted(caption, 'embedded_subtitles', duration > 180 or len(raw) >= VIDEO_SUBTITLE_INPUT_LIMIT)
    except subprocess.TimeoutExpired:
        return {'state': 'timed_out'}
    except (subprocess.SubprocessError, OSError, ValueError):
        return {'state': 'unavailable'}


def video(chunks, text_mode, start_seconds=None):
    fd = sealed_input(chunks)
    try:
        source = f'/proc/self/fd/{fd}'
        meta = json.loads(run('probe', ['-v', 'error', *MOV_INPUT,
                              '-show_entries', 'format=duration:stream=index,codec_type,codec_name,width,height', '-of', 'json', source], fd=fd))
        streams = meta.get('streams', [])
        stream = next((stream for stream in streams if stream.get('codec_type') == 'video'), {})
        width, height = int(stream.get('width', 0)), int(stream.get('height', 0))
        duration = float(meta.get('format', {}).get('duration', 0))
        if not (0 < width <= 8192 and 0 < height <= 8192 and width * height <= 20_000_000
                and math.isfinite(duration) and 0 < duration <= 3600):
            raise ValueError
        reported_duration = round(duration, 3)
        result = {'state': 'ready', 'method': 'video', 'width': width, 'height': height,
                  'durationSeconds': reported_duration, 'hasAudio': any(stream.get('codec_type') == 'audio' for stream in streams),
                  'frames': []}
        if start_seconds is not None and start_seconds >= reported_duration:
            return result
        start = start_seconds or 0
        end = min(start + VIDEO_SEGMENT_SECONDS, reported_duration) if start_seconds is not None else duration
        frames = []
        for instant in ([start, start + (end - start) / 2] if end - start >= 2 else [start]):
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                limit = ['-t', str(end - instant)] if start_seconds is not None else []
                frame = run('frame', ['-nostdin', '-v', 'error', '-ss', str(instant), '-threads', '1', *MOV_INPUT,
                              '-i', source, '-map', '0:v:0', *limit, '-frames:v', '1', '-an', '-sn',
                              '-filter_threads', '1', '-vf', 'scale=640:640:force_original_aspect_ratio=decrease',
                              '-threads', '1', '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], fd=fd, timeout=2.5)
            except (subprocess.SubprocessError, OSError):
                continue
            if 0 < len(frame) <= 320 * 1024:
                frames.append((round(instant, 2), frame))
        result['frames'] = [{'atSeconds': instant, 'base64': base64.b64encode(frame).decode('ascii')}
                            for instant, frame in frames]
        if text_mode:
            result['subtitles'] = video_subtitles(fd, source, streams, duration, None if start_seconds is None else (start, end))
            if text_mode == 'text' and (start_seconds is not None or result['subtitles']['state'] != 'ready'):
                result['frameOcr'] = []
                for instant, frame in frames:
                    try:
                        text = image_ocr(frame, timeout=1.25, limit=FRAME_OCR_TEXT_LIMIT)
                    except FileNotFoundError:
                        text = {'state': 'unavailable'}
                    except subprocess.TimeoutExpired:
                        text = {'state': 'timed_out'}
                    except (OSError, UnicodeError, subprocess.CalledProcessError):
                        text = {'state': 'unsafe_or_invalid'}
                    result['frameOcr'].append({'atSeconds': instant, **text})
        return result
    finally:
        os.close(fd)


def gif_blocks_end(data, position):
    while position < len(data):
        size = data[position]
        position += 1
        if size == 0:
            return position
        position += size
    raise ValueError


def gif_timeline(data):
    if len(data) < 14 or data[:6] not in (b'GIF87a', b'GIF89a'):
        raise ValueError
    width, height, palette = struct.unpack_from('<HHB', data, 6)
    if not (1 <= width <= 2048 and 1 <= height <= 2048):
        raise ValueError
    position = 13 + (3 * (2 << (palette & 7)) if palette & 128 else 0)
    times, total, delay = [], 0, 100
    while position < len(data):
        marker = data[position]
        position += 1
        if marker == 0x3b and times and position == len(data):
            return times, total
        if marker == 0x21:
            if position >= len(data):
                raise ValueError
            extension = data[position]
            position += 1
            if extension == 0xf9:
                if position + 6 > len(data) or data[position] != 4 or data[position + 5] != 0:
                    raise ValueError
                # GIF delays are centiseconds. Use a display delay for absent or zero timing.
                delay = int.from_bytes(data[position + 2:position + 4], 'little') * 10 or 100
                position += 6
            elif extension in (0xff, 0xfe):
                position = gif_blocks_end(data, position)
            else:
                raise ValueError
        elif marker == 0x2c and position + 9 <= len(data):
            left, top, columns, rows, local_palette = struct.unpack_from('<HHHHB', data, position)
            position += 9 + (3 * (2 << (local_palette & 7)) if local_palette & 128 else 0)
            if not (0 < columns <= width - left and 0 < rows <= height - top
                    and position < len(data) and 2 <= data[position] <= 8):
                raise ValueError
            position = gif_blocks_end(data, position + 1)
            times.append((total, delay))
            total += delay
            delay = 100
            if len(times) > 300 or width * height * len(times) > 64_000_000 or total > 120_000:
                raise ValueError
        else:
            raise ValueError
    raise ValueError


def sample_indexes(frame_count):
    count = min(frame_count, STICKER_SAMPLE_COUNT)
    return [round(index * (frame_count - 1) / max(1, count - 1)) for index in range(count)]


def gif_sticker_images(data, indexes):
    select = '+'.join(f'eq(n\\,{index})' for index in indexes)
    return run('frame', ['-nostdin', '-v', 'error', '-xerror', '-threads', '1', '-max_alloc', '67108864',
                         '-protocol_whitelist', 'pipe', '-f', 'gif', '-ignore_loop', '1', '-i', 'pipe:0',
                         '-map', '0:v:0', '-an', '-sn', '-filter_threads', '1',
                         '-vf', 'select=' + select + ',scale=640:640:force_original_aspect_ratio=decrease',
                         '-fps_mode', 'passthrough', '-frames:v', str(len(indexes)), '-threads', '1', '-map_metadata', '-1',
                         '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], input_data=data, timeout=3.5)


def apng_timeline(data):
    if not data.startswith(PNG_SIGNATURE) or len(data) < 33 or data[8:16] != b'\0\0\0\x0dIHDR':
        raise ValueError
    width, height = struct.unpack_from('>2I', data, 16)
    if not (1 <= width <= 2048 and 1 <= height <= 2048):
        raise ValueError
    position, sequence, total = 8, 0, 0
    declared, times = None, []
    seen_idat, base_data, frame_data, frame_uses_idat = False, False, False, False
    for _ in range(4096):
        if position + 12 > len(data):
            break
        length, kind = struct.unpack_from('>I4s', data, position)
        start = position + 8
        end = start + length
        if end + 4 > len(data) or zlib.crc32(data[position + 4:end]) != int.from_bytes(data[end:end + 4], 'big'):
            raise ValueError
        position = end + 4
        if kind == b'acTL':
            if length != 8 or declared is not None or seen_idat:
                raise ValueError
            declared = int.from_bytes(data[start:start + 4], 'big')
            if not (1 <= declared <= 300 and width * height * declared <= 64_000_000):
                raise ValueError
        elif kind == b'fcTL':
            if length != 26 or declared is None or len(times) >= declared or (times and not frame_data):
                raise ValueError
            number, columns, rows, left, top, numerator, denominator, disposal, blend = struct.unpack_from('>5I2H2B', data, start)
            frame_uses_idat = not seen_idat
            if (number != sequence or not (0 < columns <= width - left and 0 < rows <= height - top)
                    or (frame_uses_idat and (columns != width or rows != height))
                    or disposal > 2 or blend > 1):
                raise ValueError
            sequence += 1
            denominator = denominator or 100
            delay = max(1, (1000 * numerator + denominator // 2) // denominator) if numerator else 100
            times.append((total, delay))
            total += delay
            if total > 120_000:
                raise ValueError
            frame_data = False
        elif kind == b'IDAT':
            if declared is None or (times and not frame_uses_idat):
                raise ValueError
            seen_idat = True
            base_data = base_data or length > 0
            if frame_uses_idat:
                frame_data = base_data
        elif kind == b'fdAT':
            if (length < 4 or not times or not base_data or frame_uses_idat
                    or int.from_bytes(data[start:start + 4], 'big') != sequence):
                raise ValueError
            sequence += 1
            frame_data = frame_data or length > 4
        elif kind == b'IEND':
            if length == 0 and position == len(data) and base_data and frame_data and len(times) == declared:
                return times, total
            break
    raise ValueError


def apng_sticker_images(data, indexes):
    select = '+'.join(f'eq(n\\,{index})' for index in indexes)
    # Use each composited frame's timestamps for both sides of the white background overlay.
    graph = (f'[0:v]select={select},format=rgba,split[back][front];'
             '[back]format=rgb24,drawbox=color=white:t=fill[paper];'
             '[paper][front]overlay=shortest=1:format=rgb,scale=640:640:force_original_aspect_ratio=decrease[preview]')
    fd = sealed_input([data])
    try:
        return run('frame', ['-nostdin', '-v', 'error', '-xerror', '-threads', '1', '-max_alloc', '67108864',
                             '-protocol_whitelist', 'file,pipe', '-f', 'apng', '-ignore_loop', '1',
                             '-i', f'/proc/self/fd/{fd}', '-filter_complex_threads', '1', '-filter_complex', graph,
                             '-map', '[preview]', '-fps_mode', 'passthrough', '-frames:v', str(len(indexes)), '-threads', '1',
                             '-map_metadata', '-1', '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], fd=fd, timeout=3.5)
    finally:
        os.close(fd)


class WebPData(ctypes.Structure):
    _fields_ = [('bytes', ctypes.c_char_p), ('size', ctypes.c_size_t)]


def webp_timeline(data, width, height):
    position = 12
    times, timestamps, total, native_total = [], [], 0, 0
    while position + 8 <= len(data):
        kind = data[position:position + 4]
        size = int.from_bytes(data[position + 4:position + 8], 'little')
        start = position + 8
        position = start + size + (size & 1)
        if position > len(data):
            raise ValueError
        if kind == b'ANMF':
            if size < 16:
                raise ValueError
            left, top, columns, rows, delay = [int.from_bytes(data[offset:offset + 3], 'little')
                                              for offset in range(start, start + 15, 3)]
            if columns + 1 > width - 2 * left or rows + 1 > height - 2 * top:
                raise ValueError
            display = delay or 100
            times.append((total, display))
            total += display
            native_total += delay
            timestamps.append(native_total)
            if len(times) > 300 or width * height * len(times) > 64_000_000 or total > 120_000:
                raise ValueError
    if position != len(data):
        raise ValueError
    return (times, timestamps, total) if times else ([(0, 0)], [0], 0)


def webp_sticker_images(data):
    if len(data) < 20 or int.from_bytes(data[4:8], 'little') != len(data) - 8:
        raise ValueError
    try:
        decoder = ctypes.CDLL('libwebpdemux.so.2')
    except OSError as error:
        raise FileNotFoundError from error
    info = decoder.WebPGetInfo
    info.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    width, height = ctypes.c_int(), ctypes.c_int()
    if not info(data, len(data), ctypes.byref(width), ctypes.byref(height)) or not (1 <= width.value <= 2048 and 1 <= height.value <= 2048):
        raise ValueError
    width, height = width.value, height.value
    timeline, timestamps, duration = webp_timeline(data, width, height)
    indexes = sample_indexes(len(timeline))
    new = decoder.WebPAnimDecoderNewInternal
    new.argtypes = [ctypes.POINTER(WebPData), ctypes.c_void_p, ctypes.c_int]
    new.restype = ctypes.c_void_p
    get_frame = decoder.WebPAnimDecoderGetNext
    get_frame.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
    has_more = decoder.WebPAnimDecoderHasMoreFrames
    has_more.argtypes = [ctypes.c_void_p]
    destroy = decoder.WebPAnimDecoderDelete
    destroy.argtypes = [ctypes.c_void_p]
    destroy.restype = None
    source = WebPData(data, len(data))
    # This versioned API uses RGBA with default options and composites deltas before returning each frame.
    animation = new(ctypes.byref(source), None, 0x0107)
    if not animation:
        raise ValueError

    def pixels():
        for index, expected in enumerate(timestamps):
            frame, time = ctypes.c_void_p(), ctypes.c_int()
            if not get_frame(animation, ctypes.byref(frame), ctypes.byref(time)) or not frame.value or time.value != expected:
                raise ValueError
            if index in indexes:
                yield ctypes.string_at(frame, width * height * 4)
        if has_more(animation):
            raise ValueError

    try:
        fd = sealed_input(pixels())
    finally:
        destroy(animation)
    try:
        filter_graph = (f'color=white:s={width}x{height}:r=25,format=rgba[background];'
                        '[background][0:v]overlay=shortest=1:format=rgb,scale=640:640:force_original_aspect_ratio=decrease[preview]')
        images = run('frame', ['-nostdin', '-v', 'error', '-xerror', '-max_alloc', '67108864', '-threads', '1',
                               '-protocol_whitelist', 'file,pipe', '-f', 'rawvideo', '-pix_fmt', 'rgba', '-s', f'{width}x{height}',
                               '-i', f'/proc/self/fd/{fd}', '-filter_complex_threads', '1', '-filter_complex', filter_graph,
                               '-map', '[preview]', '-frames:v', str(len(indexes)), '-threads', '1', '-map_metadata', '-1',
                               '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], fd=fd, timeout=3.5)
    finally:
        os.close(fd)
    return timeline, duration, indexes, images


def sticker_frames(data, mode):
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        image_format = 'webp'
        timeline, duration, indexes, images = webp_sticker_images(data)
    elif data.startswith(PNG_SIGNATURE):
        image_format = 'apng'
        timeline, duration = apng_timeline(data)
        indexes = sample_indexes(len(timeline))
        images = apng_sticker_images(data, indexes)
    else:
        image_format = 'gif'
        timeline, duration = gif_timeline(data)
        indexes = sample_indexes(len(timeline))
        images = gif_sticker_images(data, indexes)
    frames, position = [], 0
    for index in indexes:
        # FFmpeg generated these JPEGs with no copied metadata.
        end = images.find(b'\xff\xd9', position + 2) + 2
        if not images.startswith(b'\xff\xd8', position) or not 4 <= end - position <= STICKER_FRAME_LIMIT:
            raise ValueError
        frame = images[position:end]
        position = end
        start, delay = timeline[index]
        item = {'frameNumber': index + 1, 'atMilliseconds': start, 'durationMilliseconds': delay}
        if mode != 'text':
            item['base64'] = base64.b64encode(frame).decode('ascii')
        if mode != 'image':
            try:
                item['ocr'] = image_ocr(frame, timeout=1.25, limit=FRAME_OCR_TEXT_LIMIT)
            except FileNotFoundError:
                item['ocr'] = {'state': 'unavailable'}
            except subprocess.TimeoutExpired:
                item['ocr'] = {'state': 'timed_out'}
            except (subprocess.SubprocessError, OSError, UnicodeError):
                item['ocr'] = {'state': 'unsafe_or_invalid'}
        frames.append(item)
    if position != len(images):
        raise ValueError
    return {'state': 'ready', 'format': image_format, 'frameCount': len(timeline),
            'durationMilliseconds': duration, 'frames': frames}


def main(operation):
    memory = 768 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (28, 32) if operation == 'speech' else (3, 4))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    selected_page = None
    page_count = None
    if operation == 'pdf' and len(sys.argv) > 2:
        if len(sys.argv) not in (4, 5) or sys.argv[3] not in ('text', 'image', 'both'):
            raise ValueError
        selected_page = int(sys.argv[2])
        if not 1 <= selected_page <= MAX_PDF_PAGE:
            raise ValueError
        if len(sys.argv) == 5:
            page_count = int(sys.argv[4])
            if not 1 <= page_count <= MAX_PDF_PAGES_PER_READ or selected_page + page_count - 1 > MAX_PDF_PAGE:
                raise ValueError
    if selected_page is not None:
        fd = sealed_input(stdin_chunks(MAX_PDF_PAGE_BYTES))
        try:
            if page_count is not None:
                return {'state': 'ready', 'pages': [pdf_selected_page(fd, page, sys.argv[3])
                                                   for page in range(selected_page, selected_page + page_count)]}
            return pdf_selected_page(fd, selected_page, sys.argv[3])
        finally:
            os.close(fd)
    if operation == 'video':
        args = sys.argv[2:]
        start = None
        if args[-2:-1] == ['--start-seconds']:
            start = int(args[-1])
            if not 0 <= start <= 3600:
                raise ValueError
            args = args[:-2]
        if args in ([], ['text'], ['captions']):
            limit = MAX_VIDEO_WINDOW_BYTES if start is not None else MAX_BYTES
            return video(stdin_chunks(limit), args[0] if args else None, start)
        raise ValueError
    if operation == 'speech':
        args = sys.argv[2:]
        video_source = args[-1:] == ['--video-source']
        if video_source:
            args = args[:-1]
        start = 0
        if args[-2:-1] == ['--start-seconds']:
            start = int(args[-1])
            args = args[:-2]
        language = 'auto'
        if args[-2:-1] == ['--language']:
            language = args[-1]
            args = args[:-2]
        if len(args) in (3, 4) and (not video_source or args[2] == 'mov'):
            limit = MAX_VIDEO_WINDOW_BYTES if video_source else MAX_BYTES
            return speech(stdin_chunks(limit), *args, start=start, language=language)
        raise ValueError
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise ValueError
    if operation == 'ocr':
        return image_ocr(data)
    if operation == 'sticker' and len(sys.argv) == 3 and sys.argv[2] in ('image', 'text', 'both'):
        return sticker_frames(data, sys.argv[2])
    if operation == 'pdf':
        return pdf_text(data)
    if operation in ('docx', 'xlsx'):
        with checked_zip(data) as archive:
            args = sys.argv[2:]
            if args == ['package']:
                return inspect_office_package(archive, operation)
            image_request = None
            if len(args) >= 3 and args[-3] == '--office-images':
                page, mode = int(args[-2]), args[-1]
                if not 1 <= page <= MAX_OFFICE_IMAGE_PAGE or mode not in ('image', 'ocr', 'both'):
                    raise ValueError
                image_request = (page, mode)
                args = args[:-3]
            if len(args) == 2 and args[0] == '--text-offset':
                offset = int(args[1])
                result = word_page(archive, offset) if operation == 'docx' else sheet_page(archive, offset)
            elif not args:
                result = extracted('\n'.join(word_paragraphs(archive)), 'docx') if operation == 'docx' else sheet_text(archive)
            else:
                raise ValueError
            if image_request is not None and result['state'] in ('ready', 'no_text'):
                result['officeImages'] = office_image_page(archive, operation, *image_request)
            return result
    if operation in ('doc', 'xls'):
        if len(sys.argv) == 3:
            return legacy_office(data, operation, sys.argv[2])
        if len(sys.argv) == 5 and sys.argv[3] == '--text-offset':
            return legacy_office(data, operation, sys.argv[2], int(sys.argv[4]))
    raise ValueError


if __name__ == '__main__':
    try:
        result = main(sys.argv[1])
    except FileNotFoundError:
        result = {'state': 'unavailable'}
    except subprocess.TimeoutExpired:
        result = {'state': 'timed_out'}
    except subprocess.CalledProcessError as error:
        result = {'state': 'timed_out' if error.returncode == -signal.SIGXCPU else 'unsafe_or_invalid'}
    except (ValueError, OSError, IndexError, KeyError, RuntimeError, zipfile.BadZipFile, zlib.error, ET.ParseError):
        result = {'state': 'unsafe_or_invalid'}
    print(json.dumps(result, ensure_ascii=False, allow_nan=False))
