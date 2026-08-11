/*
 * Blockchain Commons Bytewords table and encoding rules, BCR-2020-012.
 * Copyright (c) 2020 Blockchain Commons, LLC.
 * Licensed under the BSD-2-Clause-Patent license. See THIRD_PARTY_NOTICES.md.
 */

import { crc32Bytes } from './crypto.js';

const WORDS = `able acid also apex aqua arch atom aunt away axis back bald barn belt beta bias blue body brag brew bulb buzz calm cash cats chef city claw code cola cook cost crux curl cusp cyan dark data days deli dice diet door down draw drop drum dull duty each easy echo edge epic even exam exit eyes fact fair fern figs film fish fizz flap flew flux foxy free frog fuel fund gala game gear gems gift girl glow good gray grim guru gush gyro half hang hard hawk heat help high hill holy hope horn huts iced idea idle inch inky into iris iron item jade jazz join jolt jowl judo jugs jump junk jury keep keno kept keys kick kiln king kite kiwi knob lamb lava lazy leaf legs liar limp lion list logo loud love luau luck lung main many math maze memo menu meow mild mint miss monk nail navy need news next noon note numb obey oboe omit onyx open oval owls paid part peck play plus poem pool pose puff puma purr quad quiz race ramp real redo rich road rock roof ruby ruin runs rust safe saga scar sets silk skew slot soap solo song stub surf swan taco task taxi tent tied time tiny toil tomb toys trip tuna twin ugly undo unit urge user vast very veto vial vibe view visa void vows wall wand warm wasp wave waxy webs what when whiz wolf work yank yawn yell yoga yurt zaps zero zest zinc zone zoom`.split(' ');

if (WORDS.length !== 256 || WORDS.some((word) => word.length !== 4)) {
  throw new Error('Invalid Bytewords table');
}

const MINIMAL = WORDS.map((word) => word[0] + word[3]);
const BY_MINIMAL = new Map(MINIMAL.map((word, index) => [word, index]));

function asBytes(value) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError('Expected Uint8Array');
  }
  return value;
}

export function encodeMinimal(bytes) {
  const body = asBytes(bytes);
  const checksum = crc32Bytes(body);
  let result = '';
  for (const byte of body) result += MINIMAL[byte];
  for (const byte of checksum) result += MINIMAL[byte];
  return result;
}

export function decodeMinimal(text) {
  if (typeof text !== 'string' || text.length < 10 || text.length % 2 !== 0) {
    throw new Error('Invalid Bytewords');
  }
  const lowered = text.toLowerCase();
  const encoded = new Uint8Array(lowered.length / 2);
  for (let index = 0; index < encoded.length; index += 1) {
    const byte = BY_MINIMAL.get(lowered.slice(index * 2, index * 2 + 2));
    if (byte === undefined) throw new Error('Invalid Bytewords');
    encoded[index] = byte;
  }
  const body = encoded.slice(0, -4);
  const expected = crc32Bytes(body);
  for (let index = 0; index < 4; index += 1) {
    if (encoded[body.length + index] !== expected[index]) {
      throw new Error('Invalid Bytewords checksum');
    }
  }
  return body;
}

export const BYTEWORDS = Object.freeze([...WORDS]);
