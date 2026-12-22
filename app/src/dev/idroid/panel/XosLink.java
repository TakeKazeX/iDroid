// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.FileObserver;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import rikka.shizuku.Shizuku;

/**
 * Starts the host's xos0 when AirDrop needs it, and stops it afterwards: AWDL shares the radio
 * with Wi-Fi, and Mi Share needs the interface too. iOS's awdl0 is there all the time, with a link
 * and an address while xos0 runs.
 *
 * A sender nearby advertises over Bluetooth while its AirDrop view is open, and the guest's own
 * share sheet browses (ikernel touches airdrop-browse). Either starts xos0. It stops once neither
 * has been seen for a while and nothing is being transferred.
 */
final class XosLink implements ServiceConnection {
    static final String KEY = "airdrop_xos";
    private static final int APPLE = 0x004c, AIRDROP = 5;  // manufacturer data: type, length, body
    // The guest says when a browse starts, not when it ends.
    private static final int SENDER_MS = 60000, BROWSE_MS = 300000, CHECK_MS = 10000, RETRY_MS = 5000;
    // In CHECK_MS. A peer keeps its connection open long afterwards, with about 16 KB in that time.
    private static final int TRANSFER_BYTES = 1 << 16;
    private static final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor();
    private static final HostPrivilege.Listener listener = tier -> refresh();
    private static XosLink current;
    private final Context context;
    private final File snapshot, browse;
    private FileObserver observer;
    private BluetoothLeScanner scanner;
    private boolean active;
    private long wantedUntil, retryAt, lastBytes;
    private ScheduledFuture<?> check;
    private static volatile int state;
    private Shizuku.UserServiceArgs binding;
    private IBinder server;
    private XosPeers peers;
    private BluetoothLeAdvertiser advertiser;
    private final AdvertiseCallback callback = new AdvertiseCallback() {
        @Override public void onStartFailure(int errorCode) {
            Log.w("iDroid", "AirDrop advertising failed: " + errorCode);
        }
    };
    private HostPrivilege.Tier tier = HostPrivilege.Tier.NONE;

    private XosLink(Context app) {
        context = app;
        snapshot = snapshot(app);
        snapshot.delete();
        browse = new File(Kernel.home(app), "airdrop-browse");
    }

    private static File snapshot(Context c) {
        return new File(Kernel.home(c), "network-awdl");
    }

    /** Before a boot: what an app process that was killed left is not this system's. */
    static void forget(Context c) {
        snapshot(c).delete();
    }

    /** The Nearby devices permissions still to be granted, none if there are all. */
    static String[] missingPermissions(Context c) {
        return Stream.of(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT,
                        Manifest.permission.BLUETOOTH_ADVERTISE)
                .filter(p -> c.checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED)
                .toArray(String[]::new);
    }

    /** What network-awdl tells the guest: 0 no awdl0, 1 no link, else xos0's host index. */
    static int state() {
        return state;
    }

    private void publish(int host, int mtu, String address) throws IOException {
        File tmp = new File(snapshot.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write((host + " " + mtu + " " + address + "\n").getBytes(StandardCharsets.US_ASCII));
        }
        if (!tmp.renameTo(snapshot)) throw new IOException("Cannot publish awdl0");
        state = Math.max(host, 1);
        WifiLink.refresh();
    }

    private void publishIdle() {
        try {
            publish(0, 1450, "02:00:00:00:00:00");
        } catch (IOException e) {
            Log.e("iDroid", "Publishing awdl0", e);
        }
    }

    static void start(Context app) {
        worker.execute(() -> {
            if (current == null) {
                current = new XosLink(app);
                HostPrivilege.addListener(listener);
            }
            current.update();
        });
    }

    /** After a change of the setting, the privilege or the Bluetooth permissions. */
    static void refresh() {
        worker.execute(() -> {
            if (current != null) current.update();
        });
    }

    @SuppressWarnings("deprecation")
    private void observeBrowser() {
        observer = new FileObserver(browse.getPath(), FileObserver.ATTRIB) {
            @Override public void onEvent(int event, String path) {
                worker.execute(() -> {
                    if (current != XosLink.this || observer != this) return;
                    want(BROWSE_MS);
                    if (active) advertise();
                });
            }
        };
        observer.startWatching();
    }

    // A short AirDrop discovery request, for the guest's share sheet. Apple manufacturer
    // data type 5, 18-byte body, no contact hashes or device identifiers.
    private void advertise() {
        stopAdvertising();
        peers.search();
        BluetoothAdapter adapter = BluetoothLink.adapter(context);
        try {
            if (adapter != null && context.checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                    == PackageManager.PERMISSION_GRANTED) advertiser = adapter.getBluetoothLeAdvertiser();
            if (advertiser != null) {
                byte[] payload = new byte[20];
                payload[0] = 5;
                payload[1] = 18;
                AdvertiseData data = new AdvertiseData.Builder().addManufacturerData(0x004c, payload).build();
                AdvertiseSettings settings = new AdvertiseSettings.Builder().setConnectable(false)
                        .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                        .setTimeout(30000).build();
                advertiser.startAdvertising(settings, data, callback);
                return;
            }
        } catch (SecurityException | IllegalStateException e) {
            Log.w("iDroid", "Starting AirDrop discovery", e);
        }
        Log.w("iDroid", "AirDrop discovery needs Bluetooth and its permission");
    }

    private void stopAdvertising() {
        if (advertiser == null) return;
        try {
            advertiser.stopAdvertising(callback);
        } catch (SecurityException | IllegalStateException e) {
            Log.w("iDroid", "Stopping AirDrop discovery", e);
        }
        advertiser = null;
    }

    static void stop() {
        worker.execute(() -> {
            HostPrivilege.removeListener(listener);
            if (current != null) current.disconnect();
            current = null;
        });
    }

    private void update() {
        boolean enabled = context.getSharedPreferences("panel", Context.MODE_PRIVATE)
                .getBoolean(KEY, false);
        HostPrivilege.Tier next = enabled ? HostPrivilege.activeTier() : HostPrivilege.Tier.NONE;
        if (next == HostPrivilege.Tier.SHIZUKU_ADB) next = HostPrivilege.Tier.NONE;  // xos0 needs root
        if (next == tier) {
            if (server != null) scan();  // the permission may have come since
            return;
        }
        disconnect();
        tier = next;
        if (tier != HostPrivilege.Tier.NONE) publishIdle();
        if (tier == HostPrivilege.Tier.DIRECT_ROOT) {
            connect(HostPrivilege.rootServer());
        } else if (tier == HostPrivilege.Tier.SHIZUKU_ROOT) {
            // Wrapping a service obtained by the app cannot work here. The
            // ServiceManager lookup itself requires the privileged SELinux domain.
            binding = new Shizuku.UserServiceArgs(new ComponentName(context, PrivilegeRootServer.class))
                    .daemon(false).processNameSuffix("xos");
            try {
                Shizuku.bindUserService(binding, this);
            } catch (RuntimeException e) {
                Log.e("iDroid", "Binding XOS UserService", e);
                binding = null;
                disconnect();
            }
        }
    }

    @Override public void onServiceConnected(ComponentName name, IBinder service) {
        worker.execute(() -> {
            if (binding != null && current == this) connect(service);
        });
    }

    @Override public void onServiceDisconnected(ComponentName name) {
        worker.execute(() -> {
            if (current == this && binding != null) disconnect();
        });
    }

    private String mac = "";

    private int request(boolean enable) throws RemoteException {
        Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(PrivilegeRootServer.DESCRIPTOR);
            data.writeInt(enable ? 1 : 0);
            if (!server.transact(PrivilegeRootServer.CODE_XOS, data, reply, 0))
                throw new RemoteException("XOS transaction unavailable");
            reply.readException();
            int index = reply.readInt();
            mac = reply.readString();
            return index;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private void connect(IBinder service) {
        if (service == null || service == server) return;
        server = service;
        try {
            browse.createNewFile();
        } catch (IOException e) {
            Log.e("iDroid", "Watching the guest's AirDrop browse", e);
        }
        observeBrowser();
        IntentFilter filter = new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED);
        // The Bluetooth service can run outside the system UID.
        if (Build.VERSION.SDK_INT >= 33)
            context.registerReceiver(bluetooth, filter, Context.RECEIVER_EXPORTED);
        else context.registerReceiver(bluetooth, filter);
        scan();
        Log.i("iDroid", "AirDrop waits for a sender via " + tier);
    }

    private final BroadcastReceiver bluetooth = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent intent) {
            int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, 0);
            worker.execute(() -> {
                if (current != XosLink.this || server == null) return;
                if (state == BluetoothAdapter.STATE_ON) scan();
                else if (state == BluetoothAdapter.STATE_OFF) scanner = null;  // ended with the radio
            });
        }
    };

    private final ScanCallback senders = new ScanCallback() {
        @Override public void onScanResult(int type, ScanResult result) {
            worker.execute(() -> {
                if (current != XosLink.this || scanner == null) return;
                BluetoothLink.reportSender(result);
                want(SENDER_MS);
            });
        }

        @Override public void onScanFailed(int error) {
            Log.w("iDroid", "Scanning for AirDrop senders failed: " + error);
        }
    };

    // Android pauses a scan without a filter while the screen is off. HyperOS pauses this one too:
    // there, a sender is only seen with the screen on.
    private void scan() {
        if (scanner != null) return;
        scanner = BluetoothLink.scanner(context);
        if (scanner == null) return;
        ScanFilter filter = new ScanFilter.Builder()
                .setManufacturerData(APPLE, new byte[]{AIRDROP}, new byte[]{-1}).build();
        ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_BALANCED).build();
        try {
            scanner.startScan(Collections.singletonList(filter), settings, senders);
        } catch (SecurityException | IllegalStateException e) {
            Log.w("iDroid", "Scanning for AirDrop senders", e);
            scanner = null;
        }
    }

    private void want(long ms) {
        long now = SystemClock.elapsedRealtime();
        wantedUntil = Math.max(wantedUntil, now + ms);
        if (active || server == null || now < retryAt) return;
        if (acquire()) check = worker.schedule(this::expire, CHECK_MS, TimeUnit.MILLISECONDS);
        else retryAt = SystemClock.elapsedRealtime() + RETRY_MS;
    }

    private void expire() {
        if (current != this || !active) return;
        long now = SystemClock.elapsedRealtime(), bytes = bytes();
        if (bytes - lastBytes > TRANSFER_BYTES) wantedUntil = Math.max(wantedUntil, now + SENDER_MS);
        lastBytes = bytes;
        if (now >= wantedUntil) release();
        else check = worker.schedule(this::expire, CHECK_MS, TimeUnit.MILLISECONDS);
    }

    private long bytes() {
        Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(PrivilegeRootServer.DESCRIPTOR);
            server.transact(PrivilegeRootServer.CODE_XOS_BYTES, data, reply, 0);
            reply.readException();
            return reply.readLong();
        } catch (RemoteException e) {
            return 0;  // the session went with its process
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private boolean acquire() {
        try {
            int host = request(true);
            if (host == 0) return false;
            active = true;
            lastBytes = 0;
            NetworkInterface net = NetworkInterface.getByIndex(host);
            if (net == null || !"xos0".equals(net.getName())) throw new IOException("xos0 lost");
            publish(host, net.getMTU(), mac);
            peers = new XosPeers(net, server);
            peers.start();
            Log.i("iDroid", "awdl0 ready on xos0 via " + tier);
            return true;
        } catch (IOException | RemoteException | RuntimeException e) {
            Log.e("iDroid", "Starting AWDL", e);
            release();
            return false;
        }
    }

    private void release() {
        stopAdvertising();
        if (peers != null) peers.finish();
        peers = null;
        if (!active) return;
        active = false;
        if (check != null) check.cancel(false);
        check = null;
        publishIdle();
        try {
            if (server.isBinderAlive()) request(false);
        } catch (RemoteException | RuntimeException e) {
            Log.w("iDroid", "Stopping AWDL", e);
        }
        Log.i("iDroid", "awdl0 stopped");
    }

    private void disconnect() {
        release();
        tier = HostPrivilege.Tier.NONE;
        snapshot.delete();
        state = 0;
        WifiLink.refresh();
        wantedUntil = retryAt = 0;
        if (server != null) {
            server = null;
            observer.stopWatching();
            observer = null;
            context.unregisterReceiver(bluetooth);
            if (scanner != null) {
                try {
                    scanner.stopScan(senders);
                } catch (SecurityException | IllegalStateException e) {
                    Log.w("iDroid", "Stopping the scan for AirDrop senders", e);
                }
                scanner = null;
            }
        }
        if (binding != null) {
            try {
                Shizuku.unbindUserService(binding, this, true);
            } catch (RuntimeException e) {
                Log.w("iDroid", "Unbinding XOS UserService", e);
            }
            binding = null;
        }
    }
}
