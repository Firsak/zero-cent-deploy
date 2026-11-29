// Answers every request with 200 on $PORT (Cloud Run sets it), using only the standard library.
const http = require("node:http");

const port = Number(process.env.PORT || 8080);
http
  .createServer((request, response) => {
    response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    response.end("hello from the node fixture\n");
  })
  .listen(port, () => console.log(`listening on ${port}`));
