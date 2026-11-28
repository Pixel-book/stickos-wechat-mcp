export function syntheticPdf({ padding = 0, catalog = '', extra = [], scans } = {}) {
  const content = 'BT /F1 12 Tf 60 720 Td (Synthetic StickOS PDF) Tj ET\n' + ' '.repeat(padding) + '\n';
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R ' + catalog + ' >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${Buffer.byteLength(content)} >>\nstream\n${content}endstream`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ];
  if (scans) {
    const { jpeg, width, height, count } = scans;
    const data = jpeg.toString('hex') + '>\n';
    const imageId = objects.push(`<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height}`
      + ` /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode] /Length ${data.length} >>\nstream\n${data}endstream`);
    const draw = `q ${width} 0 0 ${height} 0 0 cm /PageImage Do Q\n`;
    const drawId = objects.push(`<< /Length ${draw.length} >>\nstream\n${draw}endstream`);
    const pageIds = [];
    for (let page = 0; page < count; page++) {
      pageIds.push(objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${width} ${height}] /Contents ${drawId} 0 R`
        + ` /Resources << /XObject << /PageImage ${imageId} 0 R >> >> >>`) + ' 0 R');
    }
    objects[1] = `<< /Type /Pages /Kids [3 0 R ${pageIds.join(' ')}] /Count ${pageIds.length + 1} >>`;
  }
  objects.push(...extra);
  const start = '%PDF-1.7\n';
  const segments = [start];
  let offset = Buffer.byteLength(start);
  const positions = ['0000000000 65535 f '];
  for (const [index, object] of objects.entries()) {
    positions.push(String(offset).padStart(10, '0') + ' 00000 n ');
    const segment = `${index + 1} 0 obj\n${object}\nendobj\n`;
    segments.push(segment);
    offset += Buffer.byteLength(segment);
  }
  segments.push(`xref\n0 ${positions.length}\n${positions.join('\n')}\ntrailer\n<< /Size ${positions.length} /Root 1 0 R >>\nstartxref\n${offset}\n%%EOF\n`);
  return Buffer.from(segments.join(''));
}
