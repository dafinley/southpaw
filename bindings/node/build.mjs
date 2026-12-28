import { execFileSync } from "node:child_process";
import { copyFileSync } from "node:fs";

const output = execFileSync("cargo", [
  "build", "--locked", "-p", "southpaw-node-native", "--message-format=json-render-diagnostics",
], { cwd: new URL("./native/", import.meta.url), encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });

const addon = output.trim().split("\n").map((line) => JSON.parse(line)).find(
  (event) => event.reason === "compiler-artifact" && event.target.name === "southpaw_node_native",
);
const binary = addon?.filenames.find((path) => /\.(so|dylib|dll)$/.test(path));
if (!binary) throw new Error("Cargo did not emit the Southpaw native library");
copyFileSync(binary, new URL("./native/index.node", import.meta.url));
