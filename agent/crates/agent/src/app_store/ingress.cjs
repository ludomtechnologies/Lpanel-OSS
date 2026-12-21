const fs = require('node:fs');
const net = require('node:net');

const [publicSocket, probeSocket, port] = process.argv.slice(1);

function connect(client) {
  const upstream = net.createConnection({ host: '127.0.0.1', port: Number(port) });
  client.on('error', () => upstream.destroy());
  upstream.on('error', () => client.destroy());
  client.on('close', () => upstream.destroy());
  upstream.on('close', () => client.destroy());
  client.pipe(upstream).pipe(client);
}

process.umask(0o177);
// The host proxy enforces independent public and maintenance limits.
for (const socketPath of [publicSocket, probeSocket]) {
  try {
    fs.unlinkSync(socketPath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const server = net.createServer(connect);
  server.listen(socketPath);
}
