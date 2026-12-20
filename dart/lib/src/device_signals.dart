import 'lof.dart' as lof;

/// Device risk signals collected in the mobile app.
///
/// The app sends [toJson] to the fintech's OWN backend, which forwards it in
/// the `device` field of a LOF assess call. This package never talks to LOF.
class DeviceSignals {
  const DeviceSignals({
    this.rooted = false,
    this.emulator = false,
    this.simChangedHours,
    this.appAttested,
    this.newDevice = false,
    this.deviceId,
  });

  /// Rooted / jailbroken.
  final bool rooted;

  /// Running on an emulator or simulator.
  final bool emulator;

  /// Hours since the SIM changed, or null when unknown / unchanged.
  final int? simChangedHours;

  /// Result of Play Integrity / App Attest, or null when not checked.
  final bool? appAttested;

  /// First time this device is seen for this user.
  final bool newDevice;

  /// Opaque device id. Only its `lofh1_` token leaves the device, never the raw id.
  final String? deviceId;

  /// Keys follow the LOF `device` request object: `token`, `new`, `rooted`,
  /// `emulator`, `sim_changed_hours`, `app_attested`.
  Map<String, Object?> toJson() => {
        'token': deviceId == null ? null : lof.tokenize('device', deviceId!),
        'new': newDevice,
        'rooted': rooted,
        'emulator': emulator,
        'sim_changed_hours': simChangedHours,
        'app_attested': appAttested,
      };

  @override
  bool operator ==(Object other) =>
      other is DeviceSignals &&
      other.rooted == rooted &&
      other.emulator == emulator &&
      other.simChangedHours == simChangedHours &&
      other.appAttested == appAttested &&
      other.newDevice == newDevice &&
      other.deviceId == deviceId;

  @override
  int get hashCode => Object.hash(
        rooted,
        emulator,
        simChangedHours,
        appAttested,
        newDevice,
        deviceId,
      );
}
