// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// Xamarin.Android before .NET 6 can do TLS without Android: Mono's class library talks to a BoringSSL
// in libmono-btls-shared.so. A pin written in C# (ServicePointManager.ServerCertificateValidationCallback,
// an SslStream callback) runs in one managed function, and BoringSSL asks that function for a yes or no.
// The BoringSSL is from before the method table that boringssl_table looks for, and every step inside
// the library is a direct call, so nothing in the library itself can be swapped.
//
// What can be swapped is how C# gets there: Mono looks up each native function by name with dlsym. The
// import slot of dlsym in the runtime's own libraries is taken once the TLS library is loaded, and the
// function that registers the managed callback is answered with a wrapper. The app's callback still runs;
// its "no" is turned into a yes. An app without that library (.NET 6 and later, or one that uses Java's
// TLS only) is not touched.
namespace ph::mono_btls {

// `lib` is libmono-btls-shared.so. FAILED: the runtime has no dlsym import to take.
PatternResult install(const got::Library& lib);

}  // namespace ph::mono_btls
