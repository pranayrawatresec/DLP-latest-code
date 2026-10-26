#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "../src/capture_control.h"
static DLP_CAPTURE_CONFIG config;
static unsigned checks;
static void check(int value,const char *message){++checks;if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}}
/* The DIRECTORY scope is the one with roots to validate, so the shared fixture
 * uses it. The SENSITIVITY scope — the product default — is covered on its own
 * below, where the invariant is the opposite: it must carry no roots at all. */
static void reset(void){ZeroMemory(&config,sizeof(config));config.Version=DLP_CAPTURE_CONFIG_VERSION;config.Protocol=DLP_CAPTURE_PROTOCOL;config.Mode=2;config.Scope=DLP_CAPTURE_SCOPE_DIRECTORIES;config.RootCount=1;wcscpy_s(config.Roots[0],260,L"\\Device\\HarddiskVolume3\\Protected");}
int main(void){
    reset();check(sizeof(config)==8344,"config wire layout");check(sizeof(DLP_CAPTURE_ACK)==24,"ack wire layout");
    check(DlpCaptureConfigValid(&config),"scoped enforce accepted");config.Mode=1;check(DlpCaptureConfigValid(&config),"scoped audit accepted");
    config.Mode=0;check(!DlpCaptureConfigValid(&config),"off cannot retain roots");config.RootCount=0;check(!DlpCaptureConfigValid(&config),"off cannot retain a scope selection");
    config.Scope=DLP_CAPTURE_SCOPE_SENSITIVITY;check(DlpCaptureConfigValid(&config),"empty off accepted");
    reset();config.Version=0;check(!DlpCaptureConfigValid(&config),"wrong version rejected");reset();config.Protocol=1;check(!DlpCaptureConfigValid(&config),"wrong protocol rejected");
    reset();config.Protocol=2;check(!DlpCaptureConfigValid(&config),"path-scoped protocol 2 agent rejected");
    reset();config.Protocol=3;check(!DlpCaptureConfigValid(&config),"protocol 3 agent with no unknown-action selection rejected");
    reset();config.Mode=3;check(!DlpCaptureConfigValid(&config),"unknown mode rejected");reset();config.RootCount=17;check(!DlpCaptureConfigValid(&config),"excess roots rejected");
    reset();config.RootCount=0;check(!DlpCaptureConfigValid(&config),"directory scope without folders rejected");
    reset();config.Scope=2;check(!DlpCaptureConfigValid(&config),"unknown scope rejected");
    /* Sensitivity scope: protection follows the classification, so there is
     * nothing for roots to express and a stale list must not survive. */
    reset();config.Scope=DLP_CAPTURE_SCOPE_SENSITIVITY;check(!DlpCaptureConfigValid(&config),"sensitivity scope cannot carry roots");
    config.RootCount=0;ZeroMemory(config.Roots,sizeof(config.Roots));
    check(DlpCaptureConfigValid(&config),"machine-wide sensitivity enforce accepted");
    config.Mode=1;check(DlpCaptureConfigValid(&config),"machine-wide sensitivity audit accepted");
    /* The unknown-classification selection exists only where it changes what a
     * whole machine does, and only the admin may set it. */
    config.Mode=2;config.UnknownAction=DLP_CAPTURE_UNKNOWN_ALLOW;
    check(DlpCaptureConfigValid(&config),"machine-wide sensitivity may allow unclassified reads");
    config.UnknownAction=2;check(!DlpCaptureConfigValid(&config),"unknown unknown-action rejected");
    config.UnknownAction=DLP_CAPTURE_UNKNOWN_ALLOW;config.Mode=0;
    check(!DlpCaptureConfigValid(&config),"off cannot retain an unknown-action selection");
    reset();config.UnknownAction=DLP_CAPTURE_UNKNOWN_ALLOW;
    check(!DlpCaptureConfigValid(&config),"directory scope keeps its fail-closed unknown handling");
    /* Only Enforce denies, and only when the admin chose to block. A positively
     * classified file never reaches this rule. */
    check(DlpCaptureShouldDenyUnknown(2,DLP_CAPTURE_UNKNOWN_BLOCK),"enforce blocks unclassified when told to");
    check(!DlpCaptureShouldDenyUnknown(2,DLP_CAPTURE_UNKNOWN_ALLOW),"enforce allows unclassified when told to");
    check(!DlpCaptureShouldDenyUnknown(1,DLP_CAPTURE_UNKNOWN_BLOCK),"audit never denies");
    check(!DlpCaptureShouldDenyUnknown(0,DLP_CAPTURE_UNKNOWN_BLOCK),"out of scope never denies");
    /* Boot safety. A persisted Enforce policy is live from DriverEntry, long
     * before the agent connects; with nothing able to classify or protect, the
     * sensitivity scope must not gate -- otherwise it denies the very files
     * Windows needs to start. This is the freeze the test VM hit. */
    check(DlpCaptureAgentAbsent(DLP_CAPTURE_SCOPE_SENSITIVITY,0),"sensitivity scope does not gate with no agent connected");
    check(!DlpCaptureAgentAbsent(DLP_CAPTURE_SCOPE_SENSITIVITY,4321),"sensitivity scope gates once the agent is connected");
    check(!DlpCaptureAgentAbsent(DLP_CAPTURE_SCOPE_DIRECTORIES,0),"the directory scope stays sealed with no agent");
    check(!DlpCaptureAgentAbsent(DLP_CAPTURE_SCOPE_DIRECTORIES,4321),"the directory scope stays sealed with an agent");
    reset();config.Roots[0][0]='C';check(!DlpCaptureConfigValid(&config),"non NT root rejected");
    reset();wcscpy_s(config.Roots[0],260,L"\\Device\\HarddiskVolume3\\Protected:");check(!DlpCaptureConfigValid(&config),"stream root rejected");
    reset();wcscpy_s(config.Roots[0],260,L"\\Device/HarddiskVolume3/Protected");check(!DlpCaptureConfigValid(&config),"forward slash rejected");
    reset();wcscpy_s(config.Roots[0],260,L"\\Device\\HarddiskVolume3\\Protected\\");check(!DlpCaptureConfigValid(&config),"trailing slash rejected");
    reset();for(unsigned i=0;i<260;++i)config.Roots[0][i]='x';config.Roots[0][0]='\\';check(!DlpCaptureConfigValid(&config),"unterminated root rejected");
    check(DlpCaptureCleanReusable(2,1,3,3,7,7,0,0,0,11,11,0),"complete unchanged clean stream can pass");
    check(!DlpCaptureCleanReusable(1,1,3,3,7,7,0,0,0,11,11,0),"sensitive is not a clean grant");
    check(!DlpCaptureCleanReusable(0,1,3,3,7,7,0,0,0,11,11,0),"unknown is not a clean grant");
    check(!DlpCaptureCleanReusable(2,0,3,3,7,7,0,0,0,11,11,0),"out-of-scope allow is not classified clean");
    check(!DlpCaptureCleanReusable(2,1,2,3,7,7,0,0,0,11,11,0),"changed content invalidates clean");
    check(!DlpCaptureCleanReusable(2,1,3,3,6,7,0,0,0,11,11,0),"changed policy invalidates clean");
    check(!DlpCaptureCleanReusable(2,1,3,3,7,7,1,0,0,11,11,0),"concurrent write invalidates clean");
    check(!DlpCaptureCleanReusable(2,1,3,3,7,7,0,1,0,11,11,0),"writable mapping invalidates clean");
    check(!DlpCaptureCleanReusable(2,1,3,3,7,7,0,0,1,11,11,0),"policy transition cannot release data");
    check(!DlpCaptureCleanReusable(2,1,3,3,7,7,0,0,0,11,12,0),"new model result invalidates clean without a policy change");
    check(!DlpCaptureCleanReusable(2,1,3,3,7,7,0,0,0,11,11,1),"in-flight model result publication cannot release data");
    check(DlpCaptureReadOnlyOpenValid(GENERIC_READ,1u<<24,FILE_SHARE_READ),"ordinary read-only document open admitted by access contract");
    check(DlpCaptureReadOnlyOpenValid(FILE_READ_DATA|READ_CONTROL|SYNCHRONIZE,1u<<24,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE),"reader sharing flags can coexist with stricter retained guard");
    check(!DlpCaptureReadOnlyOpenValid(GENERIC_READ,1u<<24,0),"exclusive reader cannot coexist with retained guard");
    check(!DlpCaptureReadOnlyOpenValid(FILE_READ_ATTRIBUTES,1u<<24,FILE_SHARE_READ),"metadata handle is not a data admission");
    { const ULONG writes[]={FILE_WRITE_DATA,FILE_APPEND_DATA,FILE_WRITE_EA,FILE_WRITE_ATTRIBUTES,DELETE,WRITE_DAC,WRITE_OWNER,GENERIC_WRITE,GENERIC_ALL,MAXIMUM_ALLOWED,FILE_EXECUTE};
      for(unsigned i=0;i<sizeof(writes)/sizeof(writes[0]);++i)
        check(!DlpCaptureReadOnlyOpenValid(GENERIC_READ|writes[i],1u<<24,FILE_SHARE_READ),"mutating or executable access refused"); }
    for(ULONG disposition=0;disposition<=5;++disposition)
        check(DlpCaptureReadOnlyOpenValid(GENERIC_READ,disposition<<24,FILE_SHARE_READ)==(disposition==1),"only existing-file disposition admitted before mutation");
    check(!DlpCaptureReadOnlyOpenValid(GENERIC_READ,(1u<<24)|0x1000u,FILE_SHARE_READ),"delete-on-close refused");
    check(!DlpCaptureReadOnlyOpenValid(GENERIC_READ,(1u<<24)|0x2000u,FILE_SHARE_READ),"unresolved file-ID scope refused");
    check(!DlpCaptureReadOnlyOpenValid(GENERIC_READ,(1u<<24)|0x200000u,FILE_SHARE_READ),"reparse object access refused");
    check(DlpCaptureSnapshotReusable(2,2,1,0,3,3,7,7,0,0,0,11,11,0),"committed immutable clean snapshot reusable");
    check(DlpCaptureSnapshotReusable(2,1,0,1,3,3,7,7,0,0,0,11,11,0),"committed positive snapshot retains sensitivity");
    check(!DlpCaptureSnapshotReusable(1,1,0,1,3,3,7,7,0,0,0,11,11,0),"pending lease cannot authorize mapped paging");
    check(!DlpCaptureSnapshotReusable(0,2,1,0,3,3,7,7,0,0,0,11,11,0),"clean verdict without immutable lease refused");
    check(!DlpCaptureSnapshotReusable(2,1,0,0,3,3,7,7,0,0,0,11,11,0),"unknown fail-closed deny is not positive content");
    check(!DlpCaptureSnapshotReusable(2,2,0,0,3,3,7,7,0,0,0,11,11,0),"unproven clean snapshot refused");
    check(!DlpCaptureSnapshotReusable(2,1,0,1,2,3,7,7,0,0,0,11,11,0),"changed bytes invalidate sensitive snapshot");
    check(!DlpCaptureSnapshotReusable(2,1,0,1,3,3,6,7,0,0,0,11,11,0),"changed policy invalidates sensitive snapshot");
    check(!DlpCaptureSnapshotReusable(2,1,0,1,3,3,7,7,1,0,0,11,11,0),"write in flight prevents sensitive snapshot reuse");
    check(!DlpCaptureSnapshotReusable(2,1,0,1,3,3,7,7,0,1,0,11,11,0),"writable view prevents sensitive snapshot reuse");
    check(!DlpCaptureSnapshotReusable(2,1,0,1,3,3,7,7,0,0,1,11,11,0),"policy publication prevents sensitive snapshot reuse");
    check(DlpCaptureSnapshotReusable(2,1,0,1,3,3,7,7,0,0,0,11,12,0),"unrelated result publication preserves terminal sensitive verdict");
    check(DlpCaptureSnapshotReusable(2,2,1,0,3,3,7,7,0,0,0,11,99,1),"cache population/eviction preserves terminal clean verdict");
    check(!DlpCaptureSnapshotReusable(2,2,1,0,3,3,7,8,0,0,0,11,99,1),"semantic policy change never reuses old terminal clean verdict");
    check(!DlpCaptureSnapshotReusable(1,2,1,0,3,3,7,7,0,0,0,11,99,1),"pending classification never inherits terminal result exemption");
    printf("PASS: %u capture configuration/admission checks\n",checks);return 0;
}
