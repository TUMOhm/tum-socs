// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Passive Modbus/TCP honeypot for the purple lab. It answers like a PLC but drives nothing: there is no process behind
// it. Every request is printed as one OT collector record (the format OtProtocolLogDecoder reads), tagged with the
// exercise id, so the lab can replay what a passive collector would have seen.
import net from 'node:net';

const exerciseId = process.env.PURPLE_EXERCISE_ID ?? 'unknown';
const registers = new Uint16Array(100);   // in-memory only; a write changes nothing outside this process

function record(socket, fc, address, value) {
  const write = fc === 5 || fc === 6 || fc === 15 || fc === 16;
  console.log(JSON.stringify({
    ts: new Date().toISOString(),
    ot_protocol: 'modbus',
    facility_zone: 'purple-lab',
    device_id: 'honeypot-plc-01',
    src_ip: socket.remoteAddress?.replace(/^::ffff:/, ''),
    dst_ip: socket.localAddress?.replace(/^::ffff:/, ''),
    dst_port: 502,
    function_code: String(fc),
    register_or_topic: String(40001 + address),
    metric_name: write ? 'setpoint' : 'holding_register',
    metric_value: value,
    note: `[SYNTHETIC] exercise=${exerciseId}`,
  }));
}

net.createServer((socket) => {
  let buffer = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 8) {
      const length = buffer.readUInt16BE(4);           // unit id + PDU
      if (buffer.length < 6 + length) return;
      const frame = buffer.subarray(0, 6 + length);
      buffer = buffer.subarray(6 + length);
      const [tid, unit, fc] = [frame.readUInt16BE(0), frame[6], frame[7]];
      const address = frame.length >= 10 ? frame.readUInt16BE(8) : 0;
      let pdu;
      if (fc === 3 && frame.length >= 12) {
        const qty = Math.min(frame.readUInt16BE(10), 10);
        pdu = Buffer.alloc(2 + qty * 2);
        pdu[0] = fc; pdu[1] = qty * 2;
        for (let i = 0; i < qty; i++) pdu.writeUInt16BE(registers[(address + i) % registers.length], 2 + i * 2);
        record(socket, fc, address, registers[address % registers.length]);
      } else if (fc === 16 && frame.length >= 15) {
        const value = frame.readUInt16BE(13);
        registers[address % registers.length] = value;
        pdu = Buffer.from([fc, frame[8], frame[9], frame[10], frame[11]]);   // echo address and quantity
        record(socket, fc, address, value);
      } else {
        pdu = Buffer.from([fc | 0x80, 0x01]);          // illegal function
      }
      const reply = Buffer.alloc(7 + pdu.length);
      reply.writeUInt16BE(tid, 0); reply.writeUInt16BE(0, 2); reply.writeUInt16BE(1 + pdu.length, 4); reply[6] = unit;
      pdu.copy(reply, 7);
      socket.write(reply);
    }
  });
  socket.on('error', () => {});
}).listen(502, () => console.error('ot-honeypot listening on 502'));
