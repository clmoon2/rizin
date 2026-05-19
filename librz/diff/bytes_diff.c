// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <blake3.h>

#define DIFF_BYTES_CHUNK_HASHSIZE (BLAKE3_BLOCK_LEN)
#define DIFF_BYTES_CHUNK_SIZE     (BLAKE3_CHUNK_LEN)
#define DIFF_BYTES_CHUNK_HEXLEN   (DIFF_BYTES_CHUNK_SIZE << 1)

/* Helpers for handling bytes */
#define DIFF_IS_BYTES_METHOD(x) (x.elem_at == methods_bytes.elem_at)

typedef struct byte_chunk_t {
	ut8 hash[DIFF_BYTES_CHUNK_HASHSIZE];
	const ut8 *bytes;
	ut32 n_bytes;
} ByteChunk;

static RzVector /*<ByteChunk>*/ *hash_bytes_blocks(const ut8 *buffer, size_t size) {
	blake3_hasher context;
	RzVector *chunks = rz_vector_new(sizeof(ByteChunk), NULL, NULL);
	for (size_t i = 0; i < size; i += DIFF_BYTES_CHUNK_SIZE) {
		size_t chunk_size = DIFF_BYTES_CHUNK_SIZE;
		if (i + DIFF_BYTES_CHUNK_SIZE > size) {
			chunk_size = size - i;
		}

		ByteChunk *bchunk = rz_vector_push(chunks, NULL);
		if (!bchunk) {
			rz_vector_free(chunks);
			return NULL;
		}

		bchunk->bytes = &buffer[i];
		bchunk->n_bytes = chunk_size;

		memset(&context, 0, sizeof(blake3_hasher));
		blake3_hasher_init(&context);
		blake3_hasher_update(&context, bchunk->bytes, chunk_size);
		blake3_hasher_finalize(&context, bchunk->hash, DIFF_BYTES_CHUNK_HASHSIZE);
	}

	return chunks;
}

static const void *byte_chunk_elem_at(const RzVector /*<ByteChunk>*/ *array, ut32 index) {
	return rz_vector_index_ptr(array, index);
}

static int byte_chunk_compare(const ByteChunk *a_elem, const ByteChunk *b_elem) {
	return memcmp(b_elem->hash, a_elem->hash, sizeof(a_elem->hash));
}

static ut32 byte_chunk_hash(const ByteChunk *chunk) {
	return rz_diff_hash_data(chunk->hash, sizeof(chunk->hash));
}

static void byte_chunk_stringify(const ByteChunk *chunk, RzStrBuf *sb) {
	char buf[DIFF_BYTES_CHUNK_HEXLEN + 1];
	rz_hex_bin2str(chunk->bytes, chunk->n_bytes, buf);
	buf[DIFF_BYTES_CHUNK_HEXLEN] = 0;
	rz_strbuf_set(sb, buf);
}

static void byte_chunk_free(RzVector /*<ByteChunk>*/ *array) {
	rz_vector_free(array);
}

static const MethodsInternal methods_bytes = {
	.elem_at /*  */ = (RzDiffMethodElemAt)byte_chunk_elem_at,
	.elem_hash /**/ = (RzDiffMethodElemHash)byte_chunk_hash,
	.compare /*  */ = (RzDiffMethodCompare)byte_chunk_compare,
	.stringify /**/ = (RzDiffMethodStringify)byte_chunk_stringify,
	.ignore /*   */ = fake_ignore,
	.free /*     */ = (RzDiffMethodFree)byte_chunk_free,
};
