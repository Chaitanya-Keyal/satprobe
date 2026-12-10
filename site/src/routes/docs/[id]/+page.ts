import { error } from '@sveltejs/kit';
import { CHECK_DOCS } from '$lib/core.js';
import type { EntryGenerator, PageLoad } from './$types';

export const entries: EntryGenerator = () => Object.keys(CHECK_DOCS).map((id) => ({ id }));

export const load: PageLoad = ({ params }) => {
  const doc = CHECK_DOCS[params.id];
  if (!doc) error(404, 'No check has that id.');
  return { id: params.id, doc };
};
