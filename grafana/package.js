// Puts dist/ in driolia-panel-datasource.zip, under the folder that Grafana expects.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { crc32, deflateRawSync } from 'node:zlib';

const PLUGIN = 'driolia-panel-datasource';
const FIRST_OF_JANUARY_1980 = 0x21;
const UTF_8 = 0x800;

const files = readdirSync('dist', { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name).replaceAll('\\', '/'))
    .sort();
const contents = [];
const directory = [];
let offset = 0;

for (const file of files) {
    const content = readFileSync(file);
    const compressed = deflateRawSync(content, { level: 9 });
    const name = Buffer.from(file.replace(/^dist/, PLUGIN));

    // Version needed, flags, method, time, date, checksum, sizes, name length and no extra field.
    const description = Buffer.alloc(26);
    description.writeUInt16LE(20, 0);
    description.writeUInt16LE(UTF_8, 2);
    description.writeUInt16LE(8, 4);
    description.writeUInt16LE(FIRST_OF_JANUARY_1980, 8);
    description.writeUInt32LE(crc32(content), 10);
    description.writeUInt32LE(compressed.length, 14);
    description.writeUInt32LE(content.length, 18);
    description.writeUInt16LE(name.length, 22);

    const position = Buffer.alloc(14);
    // Read by Linux as the permissions of a plain file, rw-r--r--.
    position.writeUInt32LE((0o100644 << 16) >>> 0, 6);
    position.writeUInt32LE(offset, 10);

    contents.push(Buffer.from('PK\x03\x04'), description, name, compressed);
    directory.push(Buffer.from('PK\x01\x02'), Buffer.from([20, 3]), description, position, name);
    offset += 4 + description.length + name.length + compressed.length;
}

const index = Buffer.concat(directory);
const end = Buffer.alloc(18);
end.writeUInt16LE(files.length, 4);
end.writeUInt16LE(files.length, 6);
end.writeUInt32LE(index.length, 8);
end.writeUInt32LE(offset, 12);

writeFileSync(`${PLUGIN}.zip`, Buffer.concat([...contents, index, Buffer.from('PK\x05\x06'), end]));
console.log(`${PLUGIN}.zip: ${files.length} files`);
