/* A minimal driver shaped like a vulnerable one. Built only to be analysed, never loaded. */
#include <ntddk.h>

#define IOCTL_READ CTL_CODE(0x8000, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_INFO CTL_CODE(0x8000, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

static NTSTATUS NTAPI Dispatch(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    (void)device;
    if (code == IOCTL_READ) {
        PHYSICAL_ADDRESS address;
        address.QuadPart = *(LONGLONG *)stack->Parameters.DeviceIoControl.Type3InputBuffer;
        irp->IoStatus.Information = (ULONG_PTR)MmMapIoSpace(address, 0x1000, MmNonCached);
    } else if (code == IOCTL_INFO) {
        irp->IoStatus.Information = 4;
    }
    irp->IoStatus.Status = STATUS_SUCCESS;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path) {
    UNICODE_STRING name;
    PDEVICE_OBJECT device;
    (void)path;
    RtlInitUnicodeString(&name, L"\\Device\\BlackIceTest");
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Dispatch;
    return IoCreateDevice(driver, 0, &name, 0x8000, 0, FALSE, &device);
}
