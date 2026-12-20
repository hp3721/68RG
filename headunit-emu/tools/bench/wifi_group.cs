// Short-lived Windows Wi-Fi Direct group for the GR86 phone bench.
// Never enables Mobile Hotspot, internet sharing, forwarding or firewall rules.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Windows.Devices.WiFiDirect;
using Windows.Devices.WiFi;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;
using Windows.Security.Credentials;

internal static class WifiGroup {
    private static volatile bool stop;
    private static volatile int manualChannel;
    private static readonly string Alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    [DllImport("kernel32.dll")] private static extern uint GetFileType(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int number);
    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(
        uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr handle);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(
        IntPtr handle, ref Guid interfaceGuid, uint opcode, IntPtr reserved,
        out uint dataSize, out IntPtr data, out uint opcodeType);
    [DllImport("wlanapi.dll")] private static extern uint WlanGetNetworkBssList(
        IntPtr handle, ref Guid interfaceGuid, IntPtr ssid, uint bssType,
        [MarshalAs(UnmanagedType.Bool)] bool securityEnabled, IntPtr reserved,
        out IntPtr list);
    [DllImport("wlanapi.dll")] private static extern uint WlanHostedNetworkQueryStatus(
        IntPtr handle, out IntPtr status, IntPtr reserved);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr memory);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(
        IntPtr handle, IntPtr reserved);
    private sealed class GroupAddress {
        internal int Index;
        internal string IPv4;
        internal Guid Guid;
        internal uint Channel;
        internal bool BssChannel;
        internal bool ManualChannel;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Dot11Ssid {
        internal uint Length;
        [MarshalAs(UnmanagedType.ByValArray,SizeConst=32)] internal byte[] Bytes;
    }
    [StructLayout(LayoutKind.Sequential)] private struct WlanRateSet {
        internal uint Length;
        [MarshalAs(UnmanagedType.ByValArray,SizeConst=126)] internal ushort[] Rates;
    }
    [StructLayout(LayoutKind.Sequential)] private struct WlanBssEntry {
        internal Dot11Ssid Ssid;
        internal uint PhyId;
        [MarshalAs(UnmanagedType.ByValArray,SizeConst=6)] internal byte[] Bssid;
        internal uint BssType,PhyType;
        internal int Rssi;
        internal uint Quality;
        internal byte InRegDomain;
        internal ushort BeaconPeriod;
        internal ulong Timestamp,HostTimestamp;
        internal ushort Capability;
        internal uint CenterFrequencyKhz;
        internal WlanRateSet Rates;
        internal uint IeOffset,IeSize;
    }
    private static StreamWriter PrivatePipe(string value) {
        ulong raw;
        if (!ulong.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out raw) ||
            raw==0 || raw>long.MaxValue) throw new ArgumentException("Invalid private pipe handle");
        var pointer=new IntPtr((long)raw);
        if (GetFileType(pointer)!=3 || pointer==GetStdHandle(-10) ||
            pointer==GetStdHandle(-11) || pointer==GetStdHandle(-12))
            throw new ArgumentException("A separate inherited pipe is required");
        var writer=new StreamWriter(new FileStream(new SafeFileHandle(pointer,false),FileAccess.Write));
        writer.AutoFlush=true;
        return writer;
    }
    private static long NewGeneration() {
        var bytes=new byte[8];
        using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(bytes);
        long value=BitConverter.ToInt64(bytes,0)&long.MaxValue;
        return value==0 ? 1 : value;
    }
    private static string RandomText(int length) {
        byte[] bytes=new byte[length];
        using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(bytes);
        char[] text=new char[length];
        for(int i=0;i<length;i++) text[i]=Alphabet[bytes[i]&31];
        return new string(text);
    }
    private static bool HotspotOff() {
        var current=NetworkInformation.GetInternetConnectionProfile();
        if (current==null) return true;
        var manager=NetworkOperatorTetheringManager.CreateFromConnectionProfile(current);
        return manager.TetheringOperationalState==TetheringOperationalState.Off;
    }
    private static List<GroupAddress> Groups() {
        var entries=new List<GroupAddress>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces()) {
            if (n.OperationalStatus!=OperationalStatus.Up ||
                n.Description.IndexOf("Wi-Fi Direct",StringComparison.OrdinalIgnoreCase)<0) continue;
            var props=n.GetIPProperties();
            foreach (var a in props.UnicastAddresses) {
                if (a.Address.AddressFamily!=AddressFamily.InterNetwork) continue;
                var ipv4=props.GetIPv4Properties();
                if (ipv4==null || ipv4.Index<=0 || a.Address.ToString()=="0.0.0.0" ||
                    a.Address.IsIPv6LinkLocal) continue;
                Guid guid;
                if (!Guid.TryParse(n.Id,out guid)) guid=Guid.Empty;
                entries.Add(new GroupAddress {Index=ipv4.Index,IPv4=a.Address.ToString(),Guid=guid});
            }
        }
        return entries;
    }
    private static string Group() {
        var entries=new List<string>();
        foreach (var a in Groups()) entries.Add("ifIndex="+a.Index+" IPv4="+a.IPv4);
        return String.Join(" ",entries.ToArray());
    }
    // wlan_intf_opcode_channel_number = 8. Query the exact Direct interface,
    // never the primary Wi-Fi adapter's unrelated channel.
    private static uint CurrentChannel(Guid guid) {
        uint status;
        return CurrentChannel(guid,out status);
    }
    private static uint CurrentChannel(Guid guid,out uint queryStatus) {
        queryStatus=0;
        uint version;
        IntPtr handle=IntPtr.Zero;
        uint opened=WlanOpenHandle(2,IntPtr.Zero,out version,out handle);
        if (opened!=0 || handle==IntPtr.Zero) {
            if (handle!=IntPtr.Zero) WlanCloseHandle(handle,IntPtr.Zero);
            queryStatus=opened!=0 ? opened : 6;
            return 0;
        }
        try {
            uint bytes,kind;
            IntPtr data=IntPtr.Zero;
            uint status=WlanQueryInterface(handle,ref guid,8,IntPtr.Zero,
                                           out bytes,out data,out kind);
            queryStatus=status;
            try {
                if (status!=0 || data==IntPtr.Zero || bytes!=4) return 0;
                int value=Marshal.ReadInt32(data);
                return value>=1 && value<=196 ? (uint)value : 0;
            } finally {
                if (data!=IntPtr.Zero) WlanFreeMemory(data);
            }
        } finally {
            WlanCloseHandle(handle,IntPtr.Zero);
        }
    }
    private static uint ChannelFromFrequency(uint khz) {
        if (khz==2484000) return 14;
        if (khz>=2412000 && khz<=2472000 && (khz-2407000)%5000==0)
            return (khz-2407000)/5000;
        // Do not interpret 6 GHz frequencies as overlapping 5 GHz numbers.
        if (khz>=5160000 && khz<=5885000 && (khz-5000000)%5000==0)
            return (khz-5000000)/5000;
        return 0;
    }
    private static int HostedStatusDiagnostic() {
        uint version;
        IntPtr handle=IntPtr.Zero;
        uint opened=WlanOpenHandle(2,IntPtr.Zero,out version,out handle);
        if (opened!=0 || handle==IntPtr.Zero) {
            if (handle!=IntPtr.Zero) WlanCloseHandle(handle,IntPtr.Zero);
            Console.WriteLine("GR86 hosted query status="+opened);
            return 0;
        }
        try {
            IntPtr info=IntPtr.Zero;
            uint result=WlanHostedNetworkQueryStatus(handle,out info,IntPtr.Zero);
            try {
                if (result!=0 || info==IntPtr.Zero) {
                    Console.WriteLine("GR86 hosted query status="+result);
                    return 0;
                }
                // WLAN_HOSTED_NETWORK_STATUS: state at 0, IPDeviceID at 4,
                // channel frequency at 32. Never print BSSID or device GUID.
                uint state=(uint)Marshal.ReadInt32(info,0);
                if (state!=2) {
                    Console.WriteLine("GR86 hosted state="+state+
                                      " group_match=0 channel=0");
                    return 0;
                }
                Guid id=(Guid)Marshal.PtrToStructure(IntPtr.Add(info,4),typeof(Guid));
                uint khz=(uint)Marshal.ReadInt32(info,32);
                var groups=Groups();
                bool matches=groups.Count==1 && groups[0].Guid==id;
                uint channel=matches ? ChannelFromFrequency(khz) : 0;
                Console.WriteLine("GR86 hosted state="+state+" group_match="+
                                  (matches ? "1" : "0")+" channel="+channel);
                return 0;
            } finally {
                if (info!=IntPtr.Zero) WlanFreeMemory(info);
            }
        } finally {
            WlanCloseHandle(handle,IntPtr.Zero);
        }
    }
    private static int WinrtAdapterDiagnostic() {
        try {
            var adapters=WiFiAdapter.FindAllAdaptersAsync().AsTask().GetAwaiter().GetResult();
            Console.WriteLine("GR86 WinRT Wi-Fi adapters="+adapters.Count);
        } catch (Exception e) {
            Console.WriteLine("GR86 WinRT Wi-Fi adapter query="+
                              e.GetType().Name+" code="+e.HResult.ToString("X8"));
        }
        return 0;
    }
    // A fresh, random, exact SSID in the Native Wi-Fi BSS cache is an alternate
    // measurement of this publisher's beacon, never the station connection.
    // Return zero unless all observations agree on one supported channel.
    private static uint BssChannelFor(string name,out string failure) {
        failure="BSS_ABSENT";
        if (Marshal.SizeOf(typeof(WlanBssEntry))!=360 ||
            Marshal.OffsetOf(typeof(WlanBssEntry),"CenterFrequencyKhz").ToInt32()!=92)
            { failure="BSS_LAYOUT"; return 0; }
        uint version;
        IntPtr handle=IntPtr.Zero;
        uint opened=WlanOpenHandle(2,IntPtr.Zero,out version,out handle);
        if (opened!=0 || handle==IntPtr.Zero) {
            if (handle!=IntPtr.Zero) WlanCloseHandle(handle,IntPtr.Zero);
            failure="BSS_API_"+(opened!=0 ? opened : 6).ToString(CultureInfo.InvariantCulture);
            return 0;
        }
        try {
            byte[] expected=System.Text.Encoding.ASCII.GetBytes(name);
            uint found=0;
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces()) {
                if (adapter.NetworkInterfaceType!=NetworkInterfaceType.Wireless80211) continue;
                Guid guid;
                if (!Guid.TryParse(adapter.Id,out guid)) continue;
                IntPtr list=IntPtr.Zero;
                // NULL SSID lists all infrastructure BSS records and does not
                // require a scan that could interrupt the live group.
                uint status=WlanGetNetworkBssList(handle,ref guid,IntPtr.Zero,3,
                                                   false,IntPtr.Zero,out list);
                if (status!=0) {
                    if (status==5) failure="BSS_DENIED";
                    else if (failure=="BSS_ABSENT")
                        failure="BSS_API_"+status.ToString(CultureInfo.InvariantCulture);
                    continue;
                }
                try {
                    if (list==IntPtr.Zero) continue;
                    uint total=(uint)Marshal.ReadInt32(list,0);
                    uint count=(uint)Marshal.ReadInt32(list,4);
                    if (count>4096 || total<8 || (ulong)8+(ulong)count*360>total)
                        { failure="BSS_LAYOUT"; return 0; }
                    for(uint i=0;i<count;i++) {
                        IntPtr entry=IntPtr.Add(list,checked(8+(int)i*360));
                        uint length=(uint)Marshal.ReadInt32(entry,0);
                        if (length!=expected.Length || length>32) continue;
                        var bytes=new byte[(int)length];
                        Marshal.Copy(IntPtr.Add(entry,4),bytes,0,bytes.Length);
                        bool exact=true;
                        for(int j=0;j<bytes.Length;j++) if(bytes[j]!=expected[j]) exact=false;
                        if (!exact) continue;
                        uint frequency=(uint)Marshal.ReadInt32(entry,92);
                        uint channel=ChannelFromFrequency(frequency);
                        if (channel==0) { failure="BSS_FREQUENCY"; return 0; }
                        if (found!=0 && found!=channel)
                            { failure="BSS_AMBIGUOUS"; return 0; }
                        found=channel;
                    }
                } finally {
                    if (list!=IntPtr.Zero) WlanFreeMemory(list);
                }
            }
            return found;
        } finally {
            WlanCloseHandle(handle,IntPtr.Zero);
        }
    }
    private static int MeasureCurrent(string indexText,string address) {
        int index;
        System.Net.IPAddress parsed;
        if (!Int32.TryParse(indexText,NumberStyles.None,CultureInfo.InvariantCulture,
                            out index) || index<=0 ||
            !System.Net.IPAddress.TryParse(address,out parsed) ||
            parsed.AddressFamily!=AddressFamily.InterNetwork) return 1;
        var before=Groups();
        if (before.Count!=1 || before[0].Index!=index ||
            before[0].IPv4!=address) return 2;
        uint channel=before[0].Guid==Guid.Empty ? 0 : CurrentChannel(before[0].Guid);
        var after=Groups();
        if (channel==0 || after.Count!=1 || after[0].Index!=index ||
            after[0].IPv4!=address || after[0].Guid!=before[0].Guid) return 3;
        Console.WriteLine("CHANNEL|"+index+"|"+address+"|"+channel);
        return 0;
    }
    private static int Run(bool live,StreamWriter state=null,StreamWriter credentials=null,
                           bool manual=false) {
        bool owned=state!=null;
        if (owned!=(credentials!=null)) return 1;
        if (owned) state.WriteLine("PROGRESS|HOTSPOT_CHECK");
        bool hotspotOff=HotspotOff();
        bool groupAbsent=false;
        if (hotspotOff) {
            if (owned) state.WriteLine("PROGRESS|PREFLIGHT_GROUP_CHECK");
            groupAbsent=Groups().Count==0;
        }
        if (!hotspotOff || !groupAbsent) {
            Console.WriteLine("Existing hotspot or Wi-Fi Direct group. No changes.");
            return 2;
        }
        if (owned) state.WriteLine("PROGRESS|PUBLISHER_CREATE");
        var publisher=new WiFiDirectAdvertisementPublisher();
        if (owned) state.WriteLine("PROGRESS|PUBLISHER_CONFIGURE");
        var ad=publisher.Advertisement;
        ad.IsAutonomousGroupOwnerEnabled=true;
        var legacy=ad.LegacySettings;
        var name="GR86-Lab-"+RandomText(4);
        var key=RandomText(12);
        legacy.IsEnabled=true;
        legacy.Ssid=name;
        var credential=new PasswordCredential();
        credential.Password=key;
        legacy.Passphrase=credential;
        if(!legacy.IsEnabled || !ad.IsAutonomousGroupOwnerEnabled ||
           legacy.Ssid!=name || legacy.Passphrase.Password!=key ||
           publisher.Status!=WiFiDirectAdvertisementPublisherStatus.Created) return 3;
        Console.WriteLine("GR86 legacy settings verified publisher="+publisher.Status);
        if (!live) return 0;
        if (owned) ThreadPool.QueueUserWorkItem(_=>{
            try {
                if (manual) {
                    using (var input=new StreamReader(Console.OpenStandardInput())) {
                        while (!stop) {
                            string line=input.ReadLine();
                            if (line==null || line=="X") { stop=true; break; }
                            int value;
                            if (!line.StartsWith("C|",StringComparison.Ordinal) ||
                                !Int32.TryParse(line.Substring(2),NumberStyles.None,
                                                CultureInfo.InvariantCulture,out value) ||
                                value<1 || value>196 || manualChannel!=0) {
                                stop=true; break;
                            }
                            manualChannel=value;
                        }
                    }
                } else {
                    Console.OpenStandardInput().ReadByte();
                    stop=true;
                }
            } catch (IOException) { stop=true; }
        });
        Console.CancelKeyPress+=(s,e)=>{e.Cancel=true;stop=true;};
        var signal=new ManualResetEvent(false);
        publisher.StatusChanged+=(s,e)=>{
            Console.WriteLine("GR86 state="+e.Status+" error="+e.Error);
            if(e.Status==WiFiDirectAdvertisementPublisherStatus.Aborted ||
                e.Status==WiFiDirectAdvertisementPublisherStatus.Stopped) signal.Set();
        };
        var timer=Stopwatch.StartNew();
        long generation=0;
        bool announced=false;
        GroupAddress selected=null;
        string measurementFailure="NO_GROUP";
        double lastBssProbe=-100;
        try {
            if (owned) state.WriteLine("PROGRESS|START_ENTER");
            publisher.Start();
            if (owned) state.WriteLine("PROGRESS|START_RETURN");
            while (timer.Elapsed.TotalSeconds<15 && !stop &&
                   publisher.Status!=WiFiDirectAdvertisementPublisherStatus.Started &&
                   !signal.WaitOne(100)) {}
            if (stop || publisher.Status!=WiFiDirectAdvertisementPublisherStatus.Started) {
                if (owned) state.WriteLine("FAILED|PUBLISHER_NOT_STARTED");
                return 4;
            }
            if (owned) {
                state.WriteLine("PROGRESS|GROUP_WAIT");
                while (timer.Elapsed.TotalSeconds<30 && !stop &&
                       publisher.Status==WiFiDirectAdvertisementPublisherStatus.Started) {
                    state.WriteLine("PROGRESS|GROUP_ENUM_ENTER");
                    var groups=Groups();
                    state.WriteLine("PROGRESS|GROUP_ENUM_RETURN");
                    if (groups.Count>1) return 7;
                    if (groups.Count==1 && groups[0].Guid!=Guid.Empty) {
                        if (manual) {
                            var manualAgain=Groups();
                            if (manualAgain.Count==1 &&
                                manualAgain[0].Index==groups[0].Index &&
                                manualAgain[0].IPv4==groups[0].IPv4 &&
                                manualAgain[0].Guid==groups[0].Guid) {
                                selected=groups[0];
                                selected.ManualChannel=true;
                                break;
                            }
                            measurementFailure="GROUP_UNSTABLE";
                            Thread.Sleep(100);
                            continue;
                        }
                        uint queryStatus;
                        state.WriteLine("PROGRESS|CHANNEL_QUERY_ENTER");
                        uint channel=CurrentChannel(groups[0].Guid,out queryStatus);
                        state.WriteLine("PROGRESS|CHANNEL_QUERY_RETURN");
                        bool fromBss=false;
                        if (channel==0 && timer.Elapsed.TotalSeconds-lastBssProbe>=2) {
                            lastBssProbe=timer.Elapsed.TotalSeconds;
                            string bssFailure;
                            state.WriteLine("PROGRESS|BSS_QUERY_ENTER");
                            channel=BssChannelFor(name,out bssFailure);
                            state.WriteLine("PROGRESS|BSS_QUERY_RETURN");
                            fromBss=channel!=0;
                            if (!fromBss) measurementFailure=bssFailure;
                        }
                        state.WriteLine("PROGRESS|GROUP_VERIFY_ENTER");
                        var again=Groups();
                        state.WriteLine("PROGRESS|GROUP_VERIFY_RETURN");
                        if (channel!=0) measurementFailure="GROUP_UNSTABLE";
                        else if (timer.Elapsed.TotalSeconds-lastBssProbe>=2)
                            measurementFailure=queryStatus!=0 ?
                                "CHANNEL_API_"+queryStatus.ToString(CultureInfo.InvariantCulture) :
                                "CHANNEL_ZERO";
                        if (channel!=0 && again.Count==1 &&
                            again[0].Index==groups[0].Index &&
                            again[0].IPv4==groups[0].IPv4 &&
                            again[0].Guid==groups[0].Guid) {
                            selected=groups[0];
                            selected.Channel=channel;
                            selected.BssChannel=fromBss;
                            break;
                        }
                    } else measurementFailure=groups.Count==0 ? "NO_GROUP" : "NO_GUID";
                    Thread.Sleep(100);
                }
                if (selected==null) {
                    state.WriteLine("FAILED|"+measurementFailure);
                    return 9;
                }
                generation=NewGeneration();
                if (manual) {
                    credentials.WriteLine(name+"|"+key);
                    state.WriteLine("PENDING|"+generation+"|"+selected.Index+"|"+
                                    selected.IPv4);
                    double pendingAt=timer.Elapsed.TotalSeconds;
                    while (!stop && timer.Elapsed.TotalSeconds<pendingAt+90 &&
                           publisher.Status==WiFiDirectAdvertisementPublisherStatus.Started &&
                           manualChannel==0) Thread.Sleep(100);
                    var currentGroup=Groups();
                    if (manualChannel==0 || stop ||
                        publisher.Status!=WiFiDirectAdvertisementPublisherStatus.Started ||
                        currentGroup.Count!=1 ||
                        currentGroup[0].Index!=selected.Index ||
                        currentGroup[0].IPv4!=selected.IPv4 ||
                        currentGroup[0].Guid!=selected.Guid) return 11;
                    selected.Channel=(uint)manualChannel;
                } else credentials.WriteLine(name+"|"+key);
                state.WriteLine("STARTED|"+generation+"|"+selected.Index+"|"+
                                selected.IPv4+"|"+selected.Channel);
                announced=true;
            } else {
                Console.WriteLine("SSID="+name);
                Console.WriteLine("TemporaryKey="+key);
            }
            Console.WriteLine("GR86 deadline_utc="+DateTime.UtcNow.AddSeconds(298-timer.Elapsed.TotalSeconds).ToString("o"));
            var previous="";
            while (!stop && timer.Elapsed.TotalSeconds<298 && !signal.WaitOne(500)) {
                var groups=Groups();
                var current=Group();
                uint measured=0;
                if (owned) measured=selected.ManualChannel ? selected.Channel :
                    selected.BssChannel ? BssChannelFor(name,out measurementFailure) :
                    CurrentChannel(selected.Guid);
                if (owned && (groups.Count!=1 || groups[0].Index!=selected.Index ||
                              groups[0].IPv4!=selected.IPv4 ||
                              groups[0].Guid!=selected.Guid ||
                              measured!=selected.Channel)) return 8;
                if (!owned && previous!=current) {
                    Console.WriteLine("GR86 group "+current);
                    previous=current;
                }
                if (!owned && File.Exists("tmp/wifi-stop-"+name)) break;
            }
            return publisher.Status==WiFiDirectAdvertisementPublisherStatus.Aborted ? 5 : 0;
        } finally {
            if (publisher.Status==WiFiDirectAdvertisementPublisherStatus.Started) {
                publisher.Stop();
                signal.WaitOne(1500);
            }
            if (owned && announced) {
                var until=Stopwatch.StartNew();
                while (Groups().Count!=0 && until.Elapsed.TotalSeconds<3) Thread.Sleep(100);
                state.WriteLine((Groups().Count==0 ? "STOPPED|" : "STOP_FAILED|")+generation);
            }
            Console.WriteLine("GR86 final="+publisher.Status+" elapsed="+(int)timer.Elapsed.TotalSeconds);
            GC.KeepAlive(publisher);
        }
    }
    static int Main(string[] args) {
        if (args.Length==1 && args[0]=="--hosted-status")
            return HostedStatusDiagnostic();
        if (args.Length==1 && args[0]=="--winrt-adapters")
            return WinrtAdapterDiagnostic();
        if (args.Length==1 && args[0]=="--bss-selfcheck") {
            bool ok=Marshal.SizeOf(typeof(WlanBssEntry))==360 &&
                Marshal.OffsetOf(typeof(WlanBssEntry),"CenterFrequencyKhz").ToInt32()==92 &&
                ChannelFromFrequency(2412000)==1 &&
                ChannelFromFrequency(2437000)==6 &&
                ChannelFromFrequency(2484000)==14 &&
                ChannelFromFrequency(5180000)==36 &&
                ChannelFromFrequency(5825000)==165 &&
                ChannelFromFrequency(5955000)==0;
            Console.WriteLine("GR86 BSS layout and frequency mapping="+(ok ? "OK" : "INVALID"));
            return ok ? 0 : 10;
        }
        if (args.Length==3 && args[0]=="--measure-current")
            return MeasureCurrent(args[1],args[2]);
        bool owned=args.Length==5 &&
            (args[0]=="--owned-five-minutes" ||
             args[0]=="--owned-manual-five-minutes");
        if (!owned && (args.Length!=1 ||
            (args[0]!="--preflight" && args[0]!="--five-minutes"))) return 1;
        if (owned && (args[1]!="--state-handle" || args[3]!="--credential-handle")) return 1;
        try {
            if (owned) {
                using (var state=PrivatePipe(args[2]))
                using (var credentials=PrivatePipe(args[4]))
                    return Run(true,state,credentials,
                               args[0]=="--owned-manual-five-minutes");
            }
            return Run(args[0]=="--five-minutes");
        }
        catch(Exception e) {
            Console.WriteLine("GR86 Wi-Fi error="+e.GetType().Name+" code="+e.HResult.ToString("X8"));
            return 6;
        }
    }
}
