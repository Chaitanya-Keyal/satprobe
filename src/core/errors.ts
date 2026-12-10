/**
 * Thrown by decoders when input is malformed. `message` is written for people:
 * plain, specific, and safe to show in the report as-is.
 */
export class DecodeError extends Error {
  override name = 'DecodeError';
}

export function fail(message: string): never {
  throw new DecodeError(message);
}
