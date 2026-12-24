/// Prophecy for **Dart servers only** (backends, jobs, command line tools).
///
/// This library uses a project secret key (`ljp_sk_...`). Never import it in a
/// Flutter, mobile, desktop or web app: anything shipped to a user can be read,
/// and the key with it. Apps call your own backend, and the backend calls
/// Prophecy. [ProphecyClient] refuses to start inside Flutter, on Android and
/// on iOS. It is deliberately not exported by `linearjeph_lof.dart`.
library;

export 'src/prophecy.dart';
export 'src/prophecy_tools.dart';
