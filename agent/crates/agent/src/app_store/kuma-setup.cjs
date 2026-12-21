const { io } = require('/app/node_modules/socket.io-client');

const socket = io(`http://127.0.0.1:${process.argv[1]}`, { reconnection: false, timeout: 1500 });
const timer = setTimeout(() => finish(false), 3000);

function finish(initialized) {
  clearTimeout(timer);
  socket.disconnect();
  if (initialized) {
    process.stdout.write('initialized\n');
  } else {
    process.exitCode = 1;
  }
}

socket.once('connect_error', () => finish(false));
socket.once('connect', () => {
  // Kuma registers this first-user check after connecting to its database.
  socket.timeout(1500).emit('needSetup', (error, needed) => finish(!error && needed === false));
});
