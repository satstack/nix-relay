import { readLines } from "https://deno.land/std@0.201.0/io/mod.ts";
import { isNip69Order, shouldKeepNip69Order } from "./nip69-order.ts";
import { shouldKeepEvent } from "./policy.ts";

const exportEventsStdin = async (): Promise<void> => {
  if (Deno.isatty(Deno.stdin.rid)) {
    Deno.exit(1);
  }
  for await (const line of readLines(Deno.stdin)) {
    if (line.length === 0) {
      return;
    }
    exportLine(line);
  }
};

const exportLine = (line: string): void => {
  const eventJson = JSON.parse(line);

  if (isNip69Order(eventJson)) {
    if (shouldKeepNip69Order(eventJson)) {
      console.log(line);
    }
    return;
  }

  if (shouldKeepEvent(eventJson, line)) {
    console.log(line);
  }
};

await exportEventsStdin();
