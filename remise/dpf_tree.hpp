// =====================================================================
// dpf_tree.hpp -- the parts of Remise's dpf.hpp that Parry uses, UNCHANGED.
//
// Everything between the BEGIN/END markers is copied byte for byte from
// Remise's dpf.hpp (lines 24-25, 27-28, 39-47 and 95-99). Only these lines are ours: this
// comment, the include guard and includes, the closing brace of the namespace
// and the #undef of Remise's L/R macros (so they do not leak into other files).
//
// Not used from dpf.hpp: dpf_key::gen (it overwrites its random roots with fixed
// constants) and __evalinterval_mpc (it never computes the seed correction word
// outside DEBUG, and in DEBUG it sends the index bit to the peer). Parry's own
// generation code is in bb/dpf.h.
// =====================================================================
#pragma once
#include <array>
#include "aes.h"
#include "prg.h"
#include "types.hpp"
// ---- BEGIN verbatim from Remise dpf.hpp ----
#define L 0
#define R 1
namespace dpf
{
template<typename node_t, typename prgkey_t>
static inline void expand(const prgkey_t & prgkey, const node_t & seed, node_t s[2], uint8_t t[2])
{
	dpf::PRG(prgkey, clear_lsb(seed, 0b11), s, 2, 0);
	t[L] = get_lsb(s[L]);
	s[L] = clear_lsb(s[L], 0b11);
	t[R] = get_lsb(s[R]);
	s[R] = clear_lsb(s[R], 0b11);
} // dpf::expand
template<typename node_t, typename prgkey_t, size_t nodes_per_leaf>
static inline void stretch_leaf(const prgkey_t & prgkey, const node_t & seed, std::array<node_t, nodes_per_leaf> & s)
{
	dpf::PRG(prgkey, clear_lsb(seed), &s, nodes_per_leaf);
} // dpf::stretch_leaf
// ---- END verbatim from Remise dpf.hpp ----
}  // namespace dpf
#undef L
#undef R
