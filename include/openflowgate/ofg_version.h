/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#define OFG_VERSION_MAJOR 0
#define OFG_VERSION_MINOR 1
#define OFG_VERSION_PATCH 0
#define OFG_ABI_VERSION   0x00010000U

#if defined(_WIN32)
#  if defined(OFG_BUILDING_DLL)
#    define OFG_API __declspec(dllexport)
#  else
#    define OFG_API
#  endif
#  define OFG_CC __cdecl
#else
#  define OFG_API
#  define OFG_CC
#endif
